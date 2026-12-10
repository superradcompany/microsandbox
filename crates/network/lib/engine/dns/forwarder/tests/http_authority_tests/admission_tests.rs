//! Admission and first-flight parsing of a new connection after the binding expired.

use super::super::*;
use super::fixture::*;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn http_authority_new_connection_after_expiry_revalidates_fragmented_host() {
    let fixture = TtlZeroFixture::new().await;

    fixture.expire().await;
    let (upstream, response) = connect(
        &fixture,
        &[b"GE", b"T / HTTP/1.1\r\nHo", b"st: example.com\r\n\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream.as_deref(), Some(REQUEST));
    assert_eq!(response, RESPONSE);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_buffers_headers_past_peek_size() {
    let fixture = TtlZeroFixture::new().await;
    let mut request = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
    request.extend(std::iter::repeat_n(b'a', 20_000));
    request.extend_from_slice(b"\r\n\r\n");
    let chunks: Vec<&[u8]> = request.chunks(4096).collect();

    fixture.expire().await;
    let (upstream, response) = connect(&fixture, &chunks, false).await;

    assert_eq!(upstream, Some(request));
    assert_eq!(response, RESPONSE);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_disallowed_host_without_dns() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(
        &fixture,
        &[b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_duplicate_host() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(
        &fixture,
        &[b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_ip_missing_from_fresh_answer() {
    let fixture = TtlZeroFixture::new().await;
    fixture
        .answer
        .store(u32::from(Ipv4Addr::new(93, 184, 216, 35)), Ordering::SeqCst);
    fixture.expire().await;

    let (upstream, response) = connect(&fixture, &[REQUEST], false).await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_missing_host() {
    let fixture = assert_denied_after_expiry(&[b"GET / HTTP/1.1\r\n\r\n"], false).await;

    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_incomplete_headers() {
    let fixture =
        assert_denied_after_expiry(&[b"GET / HTTP/1.1\r\nHost: example.com\r\n"], true).await;

    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_headers_past_limit() {
    let mut request = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
    request.extend(std::iter::repeat_n(b'a', 70_000));
    request.extend_from_slice(b"\r\n\r\n");

    // One chunk with the terminator past the limit, and a stream that never
    // reaches it.
    let fixture = assert_denied_after_expiry(&[&request], false).await;
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
    let chunks: Vec<&[u8]> = request[..request.len() - 4].chunks(4096).collect();
    let fixture = assert_denied_after_expiry(&chunks, false).await;
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_when_peek_budget_runs_out() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;
    // Only the proxy's own timers need to move; the binding already expired.
    tokio::time::pause();

    let (upstream, response) = connect(
        &fixture,
        &[b"GET / HTTP/1.1\r\nHost: example.com\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_absolute_form_target_passes_admission_but_is_blocked_after_connect() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(
        &fixture,
        &[b"GET http://evil.test/ HTTP/1.1\r\nHost: example.com\r\n\r\n"],
        false,
    )
    .await;

    // Admission looks at `Host` only, so the upstream is dialed; the handler's
    // authority check then rejects the mismatched target before any byte is sent.
    assert_eq!(upstream, Some(Vec::new()));
    assert!(response.is_empty());
}
