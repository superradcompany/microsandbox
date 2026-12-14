//! Minimal RFC 1035 DNS wire encoder and IP answer decoder for portable runtimes.
//!
//! Used by `wasm32` / browser sandboxes to query pinned `dns.nameservers` directly over
//! UDP without pulling in OS-bound DNS or async socket dependencies.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// DNS record type for IPv4 address (`A`).
pub const DNS_TYPE_A: u16 = 1;

/// DNS record type for IPv6 address (`AAAA`).
pub const DNS_TYPE_AAAA: u16 = 28;

const DNS_CLASS_IN: u16 = 1;
const DNS_HEADER_LEN: usize = 12;
const MAX_LABEL_LEN: usize = 63;
const MAX_WIRE_NAME_LEN: usize = 255;
const MAX_POINTER_JUMPS: usize = 16;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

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
// Functions
//--------------------------------------------------------------------------------------------------

/// Encode a standard recursive DNS query (`RD=1`, `QDCOUNT=1`, `QCLASS=IN`) for `name` and `qtype`.
pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("DNS query name must not be empty".to_owned());
    }

    let mut wire_name = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN {
            return Err(format!("invalid DNS label `{label}` in `{name}`"));
        }
        wire_name.push(bytes.len() as u8);
        wire_name.extend_from_slice(bytes);
    }
    wire_name.push(0x00);

    if wire_name.len() > MAX_WIRE_NAME_LEN {
        return Err(format!("DNS query name `{name}` exceeds 255 wire bytes"));
    }

    let mut packet = Vec::with_capacity(DNS_HEADER_LEN + wire_name.len() + 4);
    packet.extend_from_slice(&id.to_be_bytes()); // ID
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags: standard query, RD=1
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
pub fn parse_dns_ip_answers(expected_id: u16, packet: &[u8]) -> Result<DnsWireResponse, String> {
    if packet.len() < DNS_HEADER_LEN {
        return Err("DNS response shorter than 12-byte header".to_owned());
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err(format!(
            "DNS response ID mismatch: expected {expected_id}, got {id}"
        ));
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response (QR=0)".to_owned());
    }

    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = DNS_HEADER_LEN;

    // Skip question entries.
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return Err("truncated DNS question section".to_owned());
        }
        offset += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl_secs: Option<u32> = None;

    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err("truncated DNS answer header".to_owned());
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
        offset += 10;

        if offset + rdlength > packet.len() {
            return Err("truncated DNS answer RDATA".to_owned());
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

    Ok(DnsWireResponse {
        rcode,
        ips,
        min_ttl_secs,
    })
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Advance past a DNS wire name (handling RFC 1035 compression pointers safely) and return the
/// byte offset immediately following the name in the original stream.
fn skip_dns_name(packet: &[u8], start: usize) -> Result<usize, String> {
    let mut cursor = start;
    let mut jumps = 0usize;
    let mut end_offset: Option<usize> = None;

    loop {
        let Some(&len) = packet.get(cursor) else {
            return Err("truncated DNS name".to_owned());
        };

        if len == 0 {
            return Ok(end_offset.unwrap_or(cursor + 1));
        }

        let tag = len & 0xc0;
        if tag == 0xc0 {
            let Some(&low) = packet.get(cursor + 1) else {
                return Err("truncated DNS compression pointer".to_owned());
            };
            if end_offset.is_none() {
                end_offset = Some(cursor + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err("DNS compression pointer loop detected".to_owned());
            }
            let target = (((len & 0x3f) as usize) << 8) | (low as usize);
            if target >= packet.len() {
                return Err("DNS compression pointer out of bounds".to_owned());
            }
            cursor = target;
            continue;
        }

        if tag != 0 {
            return Err(format!("unsupported DNS label type {tag:#04x}"));
        }

        let next = cursor + 1 + (len as usize);
        if next > packet.len() {
            return Err("truncated DNS label".to_owned());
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
