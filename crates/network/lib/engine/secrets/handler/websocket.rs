//! Track HTTP/1 response boundaries so that only the response to a verified
//! WebSocket request can release strict per-request hostname checks.

use std::collections::VecDeque;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use sha1::{Digest, Sha1};

use super::{
    ChunkedBodyState, MAX_HTTP_HEADER_BYTES, consume_chunked_body, parse_content_length,
    parse_transfer_encoding, split_http_request_line,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct UpgradeTracker {
    requests: VecDeque<Request>,
    response: Response,
}

enum Request {
    Ordinary,
    Head,
    Connect,
    WebSocket(String),
}

#[derive(Default)]
enum Response {
    #[default]
    Headers,
    Partial(Vec<u8>),
    Body(usize),
    Chunked(ChunkedBodyState),
    // Responses delimited by EOF cannot be followed by an upgrade. Also used
    // when framing is ambiguous: normal HTTP still gets its hostname checked.
    UntilClose,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UpgradeTracker {
    pub(super) fn awaiting_upgrade(&self) -> bool {
        matches!(self.requests.back(), Some(Request::WebSocket(_)))
    }

    pub(super) fn record_request(&mut self, headers: &str) {
        if matches!(self.response, Response::UntilClose) {
            return;
        }
        // Bound metadata on a connection that pipelines without reading replies.
        if self.requests.len() >= 1024 {
            self.disable();
            return;
        }
        let first = headers
            .trim_start_matches("\r\n")
            .split("\r\n")
            .next()
            .unwrap_or("");
        let request = match split_http_request_line(first) {
            Some(("GET", _, "HTTP/1.1")) => websocket_accept(headers)
                .map(Request::WebSocket)
                .unwrap_or(Request::Ordinary),
            Some(("HEAD", _, _)) => Request::Head,
            Some(("CONNECT", _, _)) => Request::Connect,
            _ => Request::Ordinary,
        };
        self.requests.push_back(request);
    }

    fn disable(&mut self) {
        self.requests.clear();
        self.response = Response::UntilClose;
    }

    pub(super) fn observe_response(&mut self, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            match &mut self.response {
                Response::UntilClose => return false,
                Response::Body(left) => {
                    let consumed = (*left).min(data.len());
                    *left -= consumed;
                    data = &data[consumed..];
                    if *left == 0 {
                        self.response = Response::Headers;
                    }
                }
                Response::Chunked(state) => match consume_chunked_body(state, data) {
                    Ok(Some(end)) => {
                        data = &data[end..];
                        self.response = Response::Headers;
                    }
                    Ok(None) => break,
                    Err(_) => self.disable(),
                },
                Response::Headers | Response::Partial(_) => {
                    if self.requests.is_empty() {
                        self.disable();
                        break;
                    }
                    // Most headers arrive together. Parse them in-place and leave
                    // a coalesced response body in the caller's buffer.
                    if matches!(self.response, Response::Headers)
                        && let Some(end) = super::find_header_boundary(
                            &data[..data.len().min(MAX_HTTP_HEADER_BYTES)],
                        )
                    {
                        if self.finish_headers(&data[..end]) {
                            return true;
                        }
                        data = &data[end..];
                        continue;
                    }
                    let mut buf = match std::mem::take(&mut self.response) {
                        Response::Partial(buf) => buf,
                        _ => Vec::new(),
                    };
                    let start = buf.len().saturating_sub(3);
                    let take = data.len().min(MAX_HTTP_HEADER_BYTES - buf.len());
                    buf.extend_from_slice(&data[..take]);
                    let Some(end) = super::find_header_boundary(&buf[start..]).map(|n| n + start)
                    else {
                        if buf.len() == MAX_HTTP_HEADER_BYTES {
                            self.disable();
                        } else {
                            self.response = Response::Partial(buf);
                        }
                        break;
                    };
                    data = &data[take - (buf.len() - end)..];
                    if self.finish_headers(&buf[..end]) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn finish_headers(&mut self, bytes: &[u8]) -> bool {
        // Parse the actual response head only. Bytes inside an HTTP response
        // body, even across TLS records, never get treated as a protocol switch.
        let mut fields = super::http_header_slots(bytes);
        let mut response = httparse::Response::new(&mut fields);
        if !super::has_crlf_lines(bytes)
            || response.parse(bytes) != Ok(httparse::Status::Complete(bytes.len()))
        {
            self.disable();
            return false;
        }
        let status = response.code.unwrap_or_default();
        if (100..200).contains(&status) && status != 101 {
            return false;
        }
        let request = self.requests.pop_front();
        let text = String::from_utf8_lossy(bytes);
        if status == 101 {
            self.disable();
            return response.version == Some(1)
                && matches!(request, Some(Request::WebSocket(ref accept))
                    if single_field(&text, "sec-websocket-accept") == Some(accept.as_str()))
                && is_upgrade(&text);
        }
        if matches!(request, Some(Request::Head)) || matches!(status, 204 | 304) {
            return false;
        }
        if matches!(request, Some(Request::Connect)) && (200..300).contains(&status) {
            self.disable();
            return false;
        }
        match (parse_transfer_encoding(&text), parse_content_length(&text)) {
            (Ok(Some(_)), Ok(None)) => {
                self.response = Response::Chunked(ChunkedBodyState::default())
            }
            (Ok(None), Ok(Some(0))) => {}
            (Ok(None), Ok(Some(n))) => self.response = Response::Body(n),
            _ => self.disable(),
        }
        false
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn fields<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    text.trim_start_matches("\r\n")
        .split("\r\n")
        .skip(1)
        .take_while(|s| !s.is_empty())
        .filter_map(|line| line.split_once(':'))
        .filter(move |(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim_matches([' ', '\t']))
}

fn single_field<'a>(text: &'a str, name: &'a str) -> Option<&'a str> {
    let mut matches = fields(text, name);
    let value = matches.next()?;
    matches.next().is_none().then_some(value)
}

fn is_upgrade(text: &str) -> bool {
    single_field(text, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && fields(text, "connection")
            .flat_map(|v| v.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

fn websocket_accept(headers: &str) -> Option<String> {
    if !is_upgrade(headers)
        || single_field(headers, "sec-websocket-version") != Some("13")
        || !matches!(parse_transfer_encoding(headers), Ok(None))
        || !matches!(parse_content_length(headers), Ok(None | Some(0)))
    {
        return None;
    }
    let key = single_field(headers, "sec-websocket-key")?;
    if key.len() != 24 || BASE64.decode(key).ok()?.len() != 16 {
        return None;
    }
    // RFC 6455 hashes the ASCII key as sent, not its decoded nonce.
    let digest = Sha1::new()
        .chain_update(key)
        .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .finalize();
    Some(BASE64.encode(digest))
}
