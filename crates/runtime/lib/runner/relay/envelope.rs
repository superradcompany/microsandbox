//! Bounded envelope inspection at the host/guest namespace boundary.
//!
//! Payload bytes stay opaque and borrowed. This is not an agent operation or
//! payload validator: future non-control names and unknown fields still pass.

use ciborium_ll::{Decoder, Header};
use microsandbox_protocol::message::MessageType;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

// Match the existing CBOR decoder's recursion bound without allocating a value
// tree. Definite byte strings (including the payload) are skipped in O(1).
const MAX_DEPTH: usize = 256;

const CONTROL_PREFIX: &[u8] = b"control.";

// Every known `MessageType` wire name fits comfortably on the stack without
// heap allocation; longer non-control names are treated as unknown future types.
const MAX_MESSAGE_TYPE_LEN: usize = 64;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InspectedEnvelope {
    pub(super) version: Option<u8>,
    pub(super) message_type: Option<MessageType>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Rejection {
    ControlNamespace,
    InvalidEnvelope,
}

enum MapKey {
    Type,
    Version,
    Other,
}

struct Cursor<'a>(&'a [u8]);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl<'a> Cursor<'a> {
    fn head(&mut self) -> Result<Header, Rejection> {
        let mut decoder = Decoder::from(self.0);
        let header = decoder.pull().map_err(|_| Rejection::InvalidEnvelope)?;
        self.0 = &self.0[decoder.offset()..];
        Ok(header)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Rejection> {
        let bytes = self.0.get(..len).ok_or(Rejection::InvalidEnvelope)?;
        self.0 = &self.0[len..];
        Ok(bytes)
    }

    fn untagged(&mut self) -> Result<Header, Rejection> {
        for _ in 0..MAX_DEPTH {
            let header = self.head()?;
            if !matches!(header, Header::Tag(_)) {
                return Ok(header);
            }
        }
        Err(Rejection::InvalidEnvelope)
    }

    // Classify a map key across definite or indefinite text chunks without allocating.
    fn read_key(&mut self) -> Result<MapKey, Rejection> {
        let Header::Text(len) = self.untagged()? else {
            return Err(Rejection::InvalidEnvelope);
        };
        let mut buf = [0u8; 2];
        let mut seen = 0usize;
        let mut chunk = |bytes: &[u8]| -> Result<(), Rejection> {
            std::str::from_utf8(bytes).map_err(|_| Rejection::InvalidEnvelope)?;
            let copy = bytes.len().min(buf.len().saturating_sub(seen));
            buf[seen..seen + copy].copy_from_slice(&bytes[..copy]);
            seen = seen.saturating_add(bytes.len()).min(buf.len());
            Ok(())
        };
        if let Some(len) = len {
            chunk(self.take(len)?)?;
        } else {
            loop {
                match self.head()? {
                    Header::Break => break,
                    Header::Text(Some(len)) => chunk(self.take(len)?)?,
                    _ => return Err(Rejection::InvalidEnvelope),
                }
            }
        }
        Ok(match (seen, buf[0]) {
            (1, b't') => MapKey::Type,
            (1, b'v') => MapKey::Version,
            _ => MapKey::Other,
        })
    }

    // Read the envelope `t` string without heap allocation, rejecting the
    // `control.` namespace across definite and indefinite chunks.
    fn read_type_value(&mut self) -> Result<Option<MessageType>, Rejection> {
        let Header::Text(len) = self.untagged()? else {
            return Err(Rejection::InvalidEnvelope);
        };
        let mut buf = [0u8; MAX_MESSAGE_TYPE_LEN];
        let mut seen = 0usize;
        let mut overflowed = false;
        let mut chunk = |bytes: &[u8]| -> Result<(), Rejection> {
            std::str::from_utf8(bytes).map_err(|_| Rejection::InvalidEnvelope)?;
            if !overflowed {
                if let Some(end) = seen.checked_add(bytes.len())
                    && end <= buf.len()
                {
                    buf[seen..end].copy_from_slice(bytes);
                    seen = end;
                } else {
                    let space = buf.len() - seen;
                    buf[seen..].copy_from_slice(&bytes[..space]);
                    seen = buf.len();
                    overflowed = true;
                }
            }
            Ok(())
        };
        if let Some(len) = len {
            chunk(self.take(len)?)?;
        } else {
            loop {
                match self.head()? {
                    Header::Break => break,
                    Header::Text(Some(len)) => chunk(self.take(len)?)?,
                    _ => return Err(Rejection::InvalidEnvelope),
                }
            }
        }
        if seen >= CONTROL_PREFIX.len() && &buf[..CONTROL_PREFIX.len()] == CONTROL_PREFIX {
            return Err(Rejection::ControlNamespace);
        }
        if overflowed {
            return Ok(None);
        }
        let wire = std::str::from_utf8(&buf[..seen]).map_err(|_| Rejection::InvalidEnvelope)?;
        Ok(MessageType::from_wire_str(wire))
    }

    fn read_optional_u8(&mut self) -> Result<Option<u8>, Rejection> {
        let before = self.0;
        if let Ok(Header::Positive(value)) = self.untagged() {
            return Ok(u8::try_from(value).ok());
        }
        self.0 = before;
        self.skip(0)?;
        Ok(None)
    }

    fn skip(&mut self, depth: usize) -> Result<(), Rejection> {
        if depth == MAX_DEPTH {
            return Err(Rejection::InvalidEnvelope);
        }
        match self.head()? {
            Header::Bytes(Some(len)) | Header::Text(Some(len)) => {
                self.take(len)?;
            }
            kind @ (Header::Bytes(None) | Header::Text(None)) => loop {
                match (kind, self.head()?) {
                    (_, Header::Break) => break,
                    (Header::Bytes(_), Header::Bytes(Some(len)))
                    | (Header::Text(_), Header::Text(Some(len))) => {
                        self.take(len)?;
                    }
                    _ => return Err(Rejection::InvalidEnvelope),
                }
            },
            Header::Array(len) => self.skip_container(len, depth, false)?,
            Header::Map(len) => self.skip_container(len, depth, true)?,
            Header::Tag(_) => self.skip(depth + 1)?,
            Header::Break => return Err(Rejection::InvalidEnvelope),
            _ => {}
        }
        Ok(())
    }

    fn skip_container(
        &mut self,
        len: Option<usize>,
        depth: usize,
        map: bool,
    ) -> Result<(), Rejection> {
        let mut remaining = len;
        loop {
            if remaining == Some(0) {
                return Ok(());
            }
            if remaining.is_none() && self.0.first() == Some(&0xff) {
                self.0 = &self.0[1..];
                return Ok(());
            }
            self.skip(depth + 1)?;
            if map {
                self.skip(depth + 1)?;
            }
            if let Some(n) = remaining.as_mut() {
                *n -= 1;
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn inspect(bytes: &[u8]) -> Result<InspectedEnvelope, Rejection> {
    let mut input = Cursor(bytes);
    let Header::Map(mut remaining) = input.untagged()? else {
        return Err(Rejection::InvalidEnvelope);
    };
    let mut has_type = false;
    let mut has_version = false;
    let mut message_type = None;
    let mut version = None;
    loop {
        if remaining == Some(0) {
            break;
        }
        if remaining.is_none() && input.0.first() == Some(&0xff) {
            input.0 = &input.0[1..];
            break;
        }
        match input.read_key()? {
            MapKey::Type => {
                if has_type {
                    return Err(Rejection::InvalidEnvelope);
                }
                has_type = true;
                message_type = input.read_type_value()?;
            }
            MapKey::Version => {
                if has_version {
                    return Err(Rejection::InvalidEnvelope);
                }
                has_version = true;
                version = input.read_optional_u8()?;
            }
            MapKey::Other => {
                input.skip(0)?;
            }
        }
        if let Some(n) = remaining.as_mut() {
            *n -= 1;
        }
    }
    if !has_type || !input.0.is_empty() {
        return Err(Rejection::InvalidEnvelope);
    }
    Ok(InspectedEnvelope {
        version,
        message_type,
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox_protocol::{
        fs::FS_INLINE_MAX_BYTES, message::PROTOCOL_VERSION, wire::Envelope,
    };

    #[test]
    fn permits_unknown_names_and_opaque_payloads() {
        let mut message = Envelope::new(1, "core.future.operation", &()).unwrap();
        // The inner payload need not be valid CBOR for a transparent relay.
        message.p = vec![0xff; 1024 * 1024];
        let mut bytes = message.encode().unwrap();
        assert_eq!(
            inspect(&bytes),
            Ok(InspectedEnvelope {
                version: Some(1),
                message_type: None,
            })
        );
        // Append an unknown, nested field to the outer map.
        assert_eq!(bytes[0], 0xa3);
        bytes[0] = 0xa4;
        bytes.extend_from_slice(b"\x61x\xbf\x61a\x9f\x01\x02\xff\xff");
        assert_eq!(
            inspect(&bytes),
            Ok(InspectedEnvelope {
                version: Some(1),
                message_type: None,
            })
        );
    }

    #[test]
    fn inspects_inline_fs_envelopes_with_opaque_max_payloads() {
        let mut write = Envelope::new(PROTOCOL_VERSION, "core.fs.write_file", &()).unwrap();
        // Non-CBOR 256 KiB payload proves `inspect` skips `p` in O(1) without decoding it.
        write.p = vec![0xff; FS_INLINE_MAX_BYTES];
        let write_bytes = write.encode().unwrap();
        assert_eq!(
            inspect(&write_bytes),
            Ok(InspectedEnvelope {
                version: Some(PROTOCOL_VERSION),
                message_type: Some(MessageType::FsWriteFile),
            })
        );

        let read = Envelope::new(PROTOCOL_VERSION, "core.fs.read_file", &()).unwrap();
        let read_bytes = read.encode().unwrap();
        assert_eq!(
            inspect(&read_bytes),
            Ok(InspectedEnvelope {
                version: Some(PROTOCOL_VERSION),
                message_type: Some(MessageType::FsReadFile),
            })
        );

        let stdin = Envelope::new(11, "core.exec.stdin", &()).unwrap();
        assert_eq!(
            inspect(&stdin.encode().unwrap()),
            Ok(InspectedEnvelope {
                version: Some(11),
                message_type: Some(MessageType::ExecStdin),
            })
        );
    }

    #[test]
    fn handles_adversarial_indefinite_multibyte_and_malformed_version_envelopes() {
        // Indefinite-length text chunks spelling "core.fs.write_file".
        assert_eq!(
            inspect(b"\xa2\x61v\x0c\x61t\x7f\x68core.fs.\x6awrite_file\xff"),
            Ok(InspectedEnvelope {
                version: Some(12),
                message_type: Some(MessageType::FsWriteFile),
            })
        );

        // > 64 B control.* name must still be rejected as ControlNamespace (definite and chunked).
        let long_control = format!("control.{}", "a".repeat(100));
        let long_control_env = Envelope::new(12, &long_control, &())
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(inspect(&long_control_env), Err(Rejection::ControlNamespace));

        let mut chunked_long_control = b"\xa1\x61t\x7f\x64cont\x64rol.".to_vec();
        chunked_long_control.push(0x78);
        chunked_long_control.push(100);
        chunked_long_control.extend(std::iter::repeat_n(b'a', 100));
        chunked_long_control.push(0xff);
        assert_eq!(
            inspect(&chunked_long_control),
            Err(Rejection::ControlNamespace)
        );

        // > 64 B non-control name with a 2-byte UTF-8 character ("é" = 0xC3 0xA9) crossing byte 64.
        let multibyte = format!("core.{}é{}", "a".repeat(58), "b".repeat(10));
        assert_eq!(multibyte.as_bytes()[63], 0xc3);
        assert_eq!(multibyte.as_bytes()[64], 0xa9);
        let multibyte_env = Envelope::new(12, &multibyte, &())
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            inspect(&multibyte_env),
            Ok(InspectedEnvelope {
                version: Some(12),
                message_type: None,
            })
        );

        // Out-of-range u8 (256), negative integer (-1), and string ("12") versions yield `None`.
        for bytes in [
            b"\xa2\x61v\x19\x01\x00\x61t\x71core.fs.read_file".as_slice(),
            b"\xa2\x61v\x20\x61t\x71core.fs.read_file",
            b"\xa2\x61v\x6212\x61t\x71core.fs.read_file",
        ] {
            assert_eq!(
                inspect(bytes),
                Ok(InspectedEnvelope {
                    version: None,
                    message_type: Some(MessageType::FsReadFile),
                })
            );
        }

        // CBOR-tagged version `tag(0, 12)` unwraps cleanly to `Some(12)`.
        assert_eq!(
            inspect(b"\xa2\x61v\xc0\x0c\x61t\x71core.fs.read_file"),
            Ok(InspectedEnvelope {
                version: Some(12),
                message_type: Some(MessageType::FsReadFile),
            })
        );
    }

    #[test]
    fn checks_chunked_keys_and_names_without_prefix_false_positives() {
        for bytes in [
            b"\xa1\x61t\x7f\x63con\x65trol.\xff".as_slice(),
            b"\xbf\x7f\x60\x61t\x60\xff\x68control.\xff",
            b"\xd9\xd9\xf7\xa1\x61t\x68control.",
        ] {
            assert_eq!(inspect(bytes), Err(Rejection::ControlNamespace));
        }
        for name in ["control", "controls.x", "Control.x", "core.control.x", ""] {
            assert_eq!(
                inspect(&Envelope::new(1, name, &()).unwrap().encode().unwrap()),
                Ok(InspectedEnvelope {
                    version: Some(1),
                    message_type: None,
                })
            );
        }
        assert_eq!(
            inspect(b"\xa1\x61t\x7f\x63con\x64trol\xff"),
            Ok(InspectedEnvelope {
                version: None,
                message_type: None,
            })
        );
    }

    #[test]
    fn rejects_ambiguous_truncated_and_excessively_nested_envelopes() {
        for bytes in [
            b"\xa2\x61t\x64core\x61t\x64core".as_slice(),
            b"\xa3\x61v\x01\x61v\x02\x61t\x64core",
            b"\xa1\x61t\x01",
            b"\xa0",
            b"\xa1\x61t\x61\xff",
            b"\xa1\x61t\x7f\x41t\xff",
            b"\xbf\x61t\x64core",
            b"\xa2\x61t\x64core\x61x\xbf\x01\xff",
        ] {
            assert_eq!(inspect(bytes), Err(Rejection::InvalidEnvelope));
        }
        let valid = Envelope::new(1, "core.exec.stdin", &())
            .unwrap()
            .encode()
            .unwrap();
        for end in 0..valid.len() {
            assert_eq!(inspect(&valid[..end]), Err(Rejection::InvalidEnvelope));
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(inspect(&trailing), Err(Rejection::InvalidEnvelope));
        let mut deep = b"\xa2\x61t\x64core\x61x".to_vec();
        deep.extend(std::iter::repeat_n(0x81, MAX_DEPTH + 1));
        deep.push(0);
        assert_eq!(inspect(&deep), Err(Rejection::InvalidEnvelope));
    }
}
