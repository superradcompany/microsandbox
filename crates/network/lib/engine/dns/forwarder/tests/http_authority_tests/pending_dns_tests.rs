//! Relay behaviour while a request waits on DNS: reply delivery and upgrades.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

use super::super::*;
use super::fixture::*;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// A `body_len` reply to request 1 followed by the 101 for a pipelined upgrade
/// request that waits on DNS. Every byte must reach the guest and the upgrade
/// must be recognised afterwards. `before_dns`: the whole reply is relayed
/// before DNS answers; larger replies are paused at the observation limit.
async fn large_reply_then_upgrade_during_pending_dns(body_len: usize, before_dns: bool) {
    let fixture = TtlZeroFixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let mut big = format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n").into_bytes();
    big.extend(std::iter::repeat_n(b'x', body_len));
    big.extend_from_slice(WS_ACCEPT);
    let reply_len = big.len();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        // The upgrade request is held back by DNS, so this reply precedes it.
        stream.write_all(&big).await.unwrap();
        let mut upgrade = vec![0; WS_REQUEST.len()];
        stream.read_exact(&mut upgrade).await.unwrap();
        let mut frame = vec![0; 8];
        stream.read_exact(&mut frame).await.unwrap();
        frame
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    let (guest_tx, mut to_guest) = mpsc::channel(8);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    fixture.expire().await;
    // Well under the upstream client's 300 ms timeout, which fails the check.
    fixture.delay.store(100, Ordering::SeqCst);
    from_guest
        .send(Bytes::from_static(WS_REQUEST))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();
    let mut received = 0;
    // Bytes that reached the guest before the DNS answer was sent.
    let mut before_answer = None;
    tokio::time::timeout(Duration::from_secs(5), async {
        while received < reply_len {
            let len = to_guest.recv().await.unwrap().len();
            if before_answer.is_none() && fixture.answers.load(Ordering::SeqCst) > 1 {
                before_answer = Some(received);
            }
            received += len;
        }
    })
    .await
    .unwrap();
    if before_dns {
        // The setup query is the only answer sent: the 101 was relayed while the
        // upgrade request was still waiting on DNS.
        assert_eq!(fixture.answers.load(Ordering::SeqCst), 1);
    } else {
        // While DNS is held the proxy reads at most `PENDING_OBSERVE_LIMIT`
        // (1 MiB) plus one 16 KiB read buffer from the server.
        assert!(before_answer.unwrap_or(received) <= 1024 * 1024 + 16 * 1024);
    }

    // Once the upgrade was recognised the flow is opaque, so non-HTTP bytes pass.
    from_guest
        .send(Bytes::from_static(b"\x82\x86binary"))
        .await
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame, b"\x82\x86binary");
    relay.abort();
}

/// A reply of two server reads reaches a guest that is not reading (its channel
/// holds one chunk) while its next request waits on DNS, and the relay then
/// ends: `deny` makes the DNS answer private so the request is blocked, else the
/// upstream resets the connection so forwarding the request fails. The guest
/// starts reading only after that, and must still get the whole reply.
async fn reply_survives_relay_end_during_pending_dns(deny: bool) {
    // Small enough that each write is one segment and so one proxy read.
    const FIRST: usize = 1000;
    const SECOND: usize = 1000;
    let fixture = TtlZeroFixture::new().await;
    if deny {
        fixture
            .answer
            .store(u32::from(Ipv4Addr::new(10, 0, 0, 9)), Ordering::SeqCst);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        let mut first = b"HTTP/1.1 200 OK\r\nContent-Length: 1950\r\n\r\n".to_vec();
        first.resize(FIRST, b'x');
        stream.write_all(&first).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        stream.write_all(&[b'y'; SECOND]).await.unwrap();
        if deny {
            // Keep the connection open; the proxy ends it.
            let _ = stream.read_u8().await;
        } else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            // Closing then sends a reset, so the proxy's next write fails.
            #[allow(deprecated)]
            stream.set_linger(Some(Duration::ZERO)).unwrap();
        }
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    let (guest_tx, mut to_guest) = mpsc::channel(1);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    fixture.expire().await;
    fixture.delay.store(200, Ordering::SeqCst);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.answers.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Let the relay act on the answer before the guest reads anything.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut received = 0;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(chunk) = to_guest.recv().await {
            received += chunk.len();
        }
    })
    .await
    .unwrap();
    assert_eq!(received, FIRST + SECOND);
    relay.await.unwrap();
    server.abort();
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn http_authority_pending_dns_does_not_stall_earlier_reply() {
    let fixture = TtlZeroFixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        stream.write_all(RESPONSE).await.unwrap();
        stream.read_exact(&mut request).await.unwrap();
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    let (guest_tx, mut to_guest) = mpsc::channel(8);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    // Request 2 arrives with an expired binding while its DNS answer is slow;
    // only then does the server answer request 1.
    fixture.expire().await;
    fixture.delay.store(200, Ordering::SeqCst);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(2), to_guest.recv())
        .await
        .unwrap();
    assert_eq!(reply.unwrap().as_ref(), RESPONSE);
    // The setup query is the only answer sent: the reply did not wait for DNS.
    assert_eq!(fixture.answers.load(Ordering::SeqCst), 1);

    drop(from_guest);
    server.abort();
    relay.abort();
}

#[tokio::test]
async fn http_authority_pending_dns_observes_large_reply_and_later_upgrade() {
    large_reply_then_upgrade_during_pending_dns(100_000, true).await;
}

#[tokio::test]
async fn http_authority_pending_dns_observes_reply_beyond_the_observation_limit() {
    large_reply_then_upgrade_during_pending_dns(3 * 1024 * 1024, false).await;
}

#[tokio::test]
async fn http_authority_pending_dns_completes_while_guest_leaves_reply_unread() {
    let fixture = TtlZeroFixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let (upload_seen, uploaded) = oneshot::channel();
    let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 400000\r\n\r\n".to_vec();
    big.extend(std::iter::repeat_n(b'x', 400_000));
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        // Written from its own task so the reply never waits for the upload.
        let (mut reader, mut writer) = stream.into_split();
        let writing = tokio::spawn(async move { writer.write_all(&big).await.unwrap() });
        reader.read_exact(&mut request).await.unwrap();
        upload_seen.send(()).unwrap();
        writing.await.unwrap();
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    // A tiny reply channel fills as soon as the guest stops reading.
    let (guest_tx, mut to_guest) = mpsc::channel(1);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    fixture.expire().await;
    fixture.delay.store(200, Ordering::SeqCst);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();

    // The guest reads nothing until its second request has reached the server.
    tokio::time::timeout(Duration::from_secs(3), uploaded)
        .await
        .expect("the pending request was not forwarded after DNS answered")
        .unwrap();
    let mut received = 0;
    tokio::time::timeout(Duration::from_secs(5), async {
        while received < 400_000 {
            received += to_guest.recv().await.unwrap().len();
        }
    })
    .await
    .unwrap();
    server.await.unwrap();
    relay.abort();
}

#[tokio::test]
async fn http_authority_pending_dns_denial_still_delivers_the_earlier_reply() {
    reply_survives_relay_end_during_pending_dns(true).await;
}

#[tokio::test]
async fn http_authority_pending_dns_upstream_write_failure_still_delivers_the_earlier_reply() {
    reply_survives_relay_end_during_pending_dns(false).await;
}
