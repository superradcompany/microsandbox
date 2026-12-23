//! Minimal RFC 1035 DNS wire encoder and IP answer decoder for portable runtimes.
//!
//! Used by `wasm32` / browser sandboxes to query pinned `dns.nameservers` directly over
//! UDP without pulling in OS-bound DNS or async socket dependencies.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// DNS record type for IPv4 address (`A`).
pub const DNS_TYPE_A: u16 = 1;

/// DNS record type for IPv6 address (`AAAA`).
pub const DNS_TYPE_AAAA: u16 = 28;

const DNS_CLASS_IN: u16 = 1;
const DNS_HEADER_LEN: usize = 12;
const DNS_QUESTION_TAIL_LEN: usize = 4;
const DNS_RR_HEADER_LEN: usize = 10;
const DNS_FLAG_RECURSION_DESIRED: u16 = 0x0100;
const DNS_FLAG_RESPONSE: u16 = 0x8000;
const DNS_FLAG_RCODE_MASK: u16 = 0x000f;
const DNS_LABEL_TYPE_MASK: u8 = 0xc0;
const DNS_POINTER_OFFSET_MASK: u8 = 0x3f;
const MAX_LABEL_LEN: usize = 63;
const MAX_WIRE_NAME_LEN: usize = 255;
const MAX_POINTER_JUMPS: usize = 16;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Errors produced while encoding a DNS query or decoding an RFC 1035 DNS response.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DnsWireError {
    /// Query name was empty or contained only dots.
    #[error("DNS query name must not be empty")]
    EmptyName,

    /// A label was empty or exceeded the 63-byte RFC 1035 limit.
    #[error("invalid DNS label `{label}` in `{name}`")]
    InvalidLabel {
        /// The offending label.
        label: String,
        /// Full input name.
        name: String,
    },

    /// Encoded wire name exceeded the 255-byte RFC 1035 limit.
    #[error("DNS query name `{0}` exceeds {MAX_WIRE_NAME_LEN} wire bytes")]
    NameTooLong(String),

    /// Response packet was truncated before the 12-byte header or within a section.
    #[error("truncated DNS {0}")]
    Truncated(&'static str),

    /// Response transaction ID did not match the query ID.
    #[error("DNS response ID mismatch: expected {expected}, got {actual}")]
    IdMismatch {
        /// Transaction ID sent in the query.
        expected: u16,
        /// Transaction ID observed in the response.
        actual: u16,
    },

    /// Packet did not set the RFC 1035 QR response bit.
    #[error("DNS packet is not a response (QR=0)")]
    NotAResponse,

    /// Name compression pointers exceeded the loop guard.
    #[error("DNS compression pointer loop detected")]
    PointerLoop,

    /// Name compression pointer targeted an offset outside the packet.
    #[error("DNS compression pointer out of bounds")]
    PointerOutOfBounds,

    /// Label length byte carried an unsupported RFC 1035 label type prefix.
    #[error("unsupported DNS label type {0:#04x}")]
    UnsupportedLabelType(u8),
}

/// Parsed IP answers extracted from an RFC 1035 DNS response packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsWireResponse {
    /// DNS response code (`0` = NOERROR, `3` = NXDOMAIN, etc.).
    pub rcode: u8,
    /// Extracted `A` and `AAAA` IP addresses from the Answer section.
    pub ips: Vec<IpAddr>,
    /// Minimum TTL across extracted IP answer records (in seconds), if any.
    pub min_ttl_secs: Option<u32>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl DnsWireResponse {
    /// Parse an RFC 1035 DNS response packet and return its `rcode`, `A`/`AAAA` answers, and min TTL.
    pub fn parse(expected_id: u16, packet: &[u8]) -> Result<Self, DnsWireError> {
        if packet.len() < DNS_HEADER_LEN {
            return Err(DnsWireError::Truncated("12-byte header"));
        }

        let id = u16::from_be_bytes([packet[0], packet[1]]);
        if id != expected_id {
            return Err(DnsWireError::IdMismatch {
                expected: expected_id,
                actual: id,
            });
        }

        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        if (flags & DNS_FLAG_RESPONSE) == 0 {
            return Err(DnsWireError::NotAResponse);
        }

        let rcode = (flags & DNS_FLAG_RCODE_MASK) as u8;
        let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

        let mut offset = DNS_HEADER_LEN;

        // Skip question entries.
        for _ in 0..qdcount {
            offset = skip_dns_name(packet, offset)?;
            if offset + DNS_QUESTION_TAIL_LEN > packet.len() {
                return Err(DnsWireError::Truncated("question section"));
            }
            offset += DNS_QUESTION_TAIL_LEN;
        }

        let mut ips = Vec::new();
        let mut min_ttl_secs: Option<u32> = None;

        for _ in 0..ancount {
            offset = skip_dns_name(packet, offset)?;
            if offset + DNS_RR_HEADER_LEN > packet.len() {
                return Err(DnsWireError::Truncated("answer header"));
            }

            let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            let ttl = u32::from_be_bytes([
                packet[offset + 4],
                packet[offset + 5],
                packet[offset + 6],
                packet[offset + 7],
            ]);
            let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
            offset += DNS_RR_HEADER_LEN;

            if offset + rdlength > packet.len() {
                return Err(DnsWireError::Truncated("answer RDATA"));
            }

            let rdata = &packet[offset..offset + rdlength];
            offset += rdlength;

            if rclass != DNS_CLASS_IN {
                continue;
            }

            let parsed = match (rtype, rdlength) {
                (DNS_TYPE_A, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                ))),
                (DNS_TYPE_AAAA, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    Some(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                _ => None,
            };

            if let Some(ip) = parsed {
                ips.push(ip);
                min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |cur| cur.min(ttl)));
            }
        }

        Ok(Self {
            rcode,
            ips,
            min_ttl_secs,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Encode a standard recursive DNS query (`RD=1`, `QDCOUNT=1`, `QCLASS=IN`) for `name` and `qtype`.
pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, DnsWireError> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(DnsWireError::EmptyName);
    }

    let mut wire_name = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN {
            return Err(DnsWireError::InvalidLabel {
                label: label.to_owned(),
                name: name.to_owned(),
            });
        }
        wire_name.push(bytes.len() as u8);
        wire_name.extend_from_slice(bytes);
    }
    wire_name.push(0x00);

    if wire_name.len() > MAX_WIRE_NAME_LEN {
        return Err(DnsWireError::NameTooLong(name.to_owned()));
    }

    let mut packet = Vec::with_capacity(DNS_HEADER_LEN + wire_name.len() + DNS_QUESTION_TAIL_LEN);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&DNS_FLAG_RECURSION_DESIRED.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    packet.extend_from_slice(&wire_name);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    Ok(packet)
}

/// Parse an RFC 1035 DNS response packet and return its `rcode`, `A`/`AAAA` answers, and min TTL.
pub fn parse_dns_ip_answers(
    expected_id: u16,
    packet: &[u8],
) -> Result<DnsWireResponse, DnsWireError> {
    DnsWireResponse::parse(expected_id, packet)
}

/// Advance past a DNS wire name (handling RFC 1035 compression pointers safely) and return the
/// byte offset immediately following the name in the original stream.
fn skip_dns_name(packet: &[u8], start: usize) -> Result<usize, DnsWireError> {
    let mut cursor = start;
    let mut jumps = 0usize;
    let mut end_offset: Option<usize> = None;

    loop {
        let Some(&len) = packet.get(cursor) else {
            return Err(DnsWireError::Truncated("name"));
        };

        if len == 0 {
            return Ok(end_offset.unwrap_or(cursor + 1));
        }

        let tag = len & DNS_LABEL_TYPE_MASK;
        if tag == DNS_LABEL_TYPE_MASK {
            let Some(&low) = packet.get(cursor + 1) else {
                return Err(DnsWireError::Truncated("compression pointer"));
            };
            if end_offset.is_none() {
                end_offset = Some(cursor + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(DnsWireError::PointerLoop);
            }
            let target = (((len & DNS_POINTER_OFFSET_MASK) as usize) << 8) | (low as usize);
            if target >= packet.len() {
                return Err(DnsWireError::PointerOutOfBounds);
            }
            cursor = target;
            continue;
        }

        if tag != 0 {
            return Err(DnsWireError::UnsupportedLabelType(tag));
        }

        let next = cursor + 1 + (len as usize);
        if next > packet.len() {
            return Err(DnsWireError::Truncated("label"));
        }
        cursor = next;
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_a_and_aaaa_answers_with_compression() {
        let query = build_dns_query(0x1234, "api.example.com.", DNS_TYPE_A).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert_eq!(&query[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&query[4..6], &[0x00, 0x01]); // QDCOUNT=1

        // Build response copying the question and adding compressed A + AAAA answers.
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x02; // ANCOUNT=2

        // Answer 1: pointer to offset 12 (0xc00c), TYPE=A, CLASS=IN, TTL=120, RDLEN=4, 93.184.216.34
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 34]);

        // Answer 2: pointer to offset 12, TYPE=AAAA, CLASS=IN, TTL=60, RDLEN=16, 2606:2800:220:1::
        let v6: Ipv6Addr = "2606:2800:220:1::".parse().unwrap();
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01]);
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&v6.octets());

        let parsed = parse_dns_ip_answers(0x1234, &resp).unwrap();
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.min_ttl_secs, Some(60));
        assert_eq!(
            parsed.ips,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), IpAddr::V6(v6),]
        );
    }

    #[test]
    fn rejects_pointer_loops_and_mismatched_ids() {
        let mut loop_pkt = vec![
            0xaa, 0xbb, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        // Self-pointing compression pointer at offset 12 -> 12.
        loop_pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);

        assert!(parse_dns_ip_answers(0xaabb, &loop_pkt).is_err());
        assert!(parse_dns_ip_answers(0x0001, &loop_pkt).is_err());
    }

    #[test]
    fn rejects_empty_or_oversized_labels() {
        assert!(build_dns_query(1, "", DNS_TYPE_A).is_err());
        assert!(build_dns_query(1, "a..b", DNS_TYPE_A).is_err());
        let long_label = "a".repeat(64);
        assert!(build_dns_query(1, &long_label, DNS_TYPE_A).is_err());
    }
}
