use crate::{
    Identity, PublicKey, Session,
    crypto::Secret,
    handshake::{Initiator, Responder},
    session::{Incoming, Timer},
    wire::{self, Packet},
};
use std::{net::SocketAddr, time::Duration};
use tokio::time::Instant;

const APP: [u8; 16] = *b"com.acme.echo/v1";

#[test]
fn kmac_uses_fixed_output_and_binary_version_label() {
    // Independent OpenSSL KMAC-256 result for a zero key, empty message and ADP-a2b || 01.
    let expected = [
        0xbd, 0x53, 0x27, 0x6d, 0x72, 0x04, 0x9a, 0x9b, 0x06, 0x3a, 0x9b, 0x44, 0xa0, 0x71, 0xdc,
        0x5d, 0xfe, 0xe6, 0x0e, 0x7a, 0x5c, 0x7d, 0x3a, 0x15, 0x6b, 0x16, 0x33, 0xf8, 0x33, 0xb2,
        0x3e, 0x6b,
    ];
    assert_eq!(*crate::crypto::mac(&[0; 32], b"a2b", &[]), expected);
}

#[tokio::test]
async fn client_retries_missing_flights() {
    use tokio::{net::UdpSocket, time::timeout};
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let identity = Identity::from_seed(&[4; 64]);
    let server = Identity::from_seed(&[8; 64]);
    let pin = PublicKey::from_bytes(&server.public_key().to_bytes()).unwrap();
    let mut responder = Responder::new(server, APP, Instant::now());
    let peer = async {
        let mut buf = [0; 1232];
        let (size, from) = socket.recv_from(&mut buf).await.unwrap();
        let first = buf[..size].to_vec();
        socket.connect(from).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap(); // First INIT was lost.
        assert_ne!(&buf[32..48], &first[32..48]);
        let nonce = buf[32..48].to_vec();
        let challenge = responder
            .challenge(Packet::parse(&buf[..size]).unwrap(), from, Instant::now())
            .unwrap();
        let challenge_sent = Instant::now();
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        let auth = buf[..size].to_vec();
        let (abandoned, old_ack) = responder
            .accept(Packet::parse(&auth).unwrap(), from, Instant::now())
            .unwrap();
        // Withhold ACK through the first two timeouts to exercise backoff.
        for seconds in [1, 3] {
            let size = socket.recv(&mut buf).await.unwrap();
            assert!(challenge_sent.elapsed() >= Duration::from_secs(seconds));
            assert_eq!(&buf[..size], auth);
        }
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..size], auth);

        // The next packet must be a fresh INIT, not a seven-second AUTH retry.
        let size = socket.recv(&mut buf).await.unwrap();
        let init = Packet::parse(&buf[..size]).unwrap();
        assert!(matches!(init, Packet::Init { .. }));
        assert_ne!(&buf[32..48], nonce);
        let challenge = responder.challenge(init, from, Instant::now()).unwrap();
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        let (session, ack) = responder
            .accept(Packet::parse(&buf[..size]).unwrap(), from, Instant::now())
            .unwrap();
        assert_ne!(session.id(), abandoned.id());
        socket.send(&old_ack).await.unwrap();
        socket.send(&ack).await.unwrap();
        session.id()
    };
    timeout(Duration::from_secs(10), async {
        let (client, id) = tokio::join!(crate::Client::connect(addr, &identity, &pin, APP), peer);
        assert_eq!(client.unwrap().session_id(), id);
    })
    .await
    .unwrap();
}

#[test]
fn cookie_issued_just_before_rotation_survives_one_full_epoch() {
    let client = Identity::from_seed(&[1; 64]);
    let server = Identity::from_seed(&[2; 64]);
    let start = Instant::now();
    let issued = start + Duration::from_millis(4999);
    let from = "127.0.0.1:1000".parse().unwrap();
    let pin = PublicKey::from_bytes(&server.public_key().to_bytes()).unwrap();
    let initiator = Initiator {
        identity: &client,
        server: &pin,
        app: APP,
    };
    let mut responder = Responder::new(server, APP, start);
    let init = initiator.init(&[5; 16]);
    let challenge = responder
        .challenge(Packet::parse(&init).unwrap(), from, issued)
        .unwrap();
    let Packet::Challenge { nonce, cookie, ct } = Packet::parse(&challenge).unwrap() else {
        panic!()
    };
    let pending = initiator.answer(nonce, cookie, ct);
    let auth = || Packet::parse(&pending.auth).unwrap();
    assert!(
        responder
            .accept(auth(), from, issued + Duration::from_secs(5))
            .is_some()
    );
    assert!(
        responder
            .accept(auth(), from, start + Duration::from_secs(10))
            .is_none()
    );
}

fn receive(
    session: &mut Session,
    addr: SocketAddr,
    bytes: &[u8],
    now: Instant,
) -> Option<Incoming> {
    let Packet::Record(record) = Packet::parse(bytes)? else {
        return None;
    };
    session.receive(addr, record, now)
}

#[test]
fn handshake_binds_keys_application_and_endpoint() {
    let client = Identity::from_seed(&[7; 64]);
    let server = Identity::from_seed(&[9; 64]);
    let pin = PublicKey::from_bytes(&server.public_key().to_bytes()).unwrap();
    let initiator = Initiator {
        identity: &client,
        server: &pin,
        app: APP,
    };
    let now = Instant::now();
    let mut responder = Responder::new(server, APP, now);
    let from = "127.0.0.1:1000".parse().unwrap();
    let elsewhere = "127.0.0.1:1001".parse().unwrap();
    let init = initiator.init(&[5; 16]);
    assert_eq!(init.len(), 1232);
    for offset in [2, 18] {
        // App_ID and Target_Hint
        let mut wrong = init.clone();
        wrong[offset] ^= 1;
        assert!(
            responder
                .challenge(Packet::parse(&wrong).unwrap(), from, now)
                .is_none()
        );
    }
    let mut invalid_key = init.clone();
    invalid_key[48..50].fill(0xff); // First packed coefficient exceeds the modulus.
    assert!(
        responder
            .challenge(Packet::parse(&invalid_key).unwrap(), from, now)
            .is_none()
    );

    let challenge = responder
        .challenge(Packet::parse(&init).unwrap(), from, now)
        .unwrap();
    assert_eq!(challenge.len(), 1210);
    let Packet::Challenge { nonce, cookie, ct } = Packet::parse(&challenge).unwrap() else {
        panic!()
    };
    let pending = initiator.answer(nonce, cookie, ct);
    assert_eq!(pending.auth.len(), 1226);
    let mut wrong_mac = pending.auth.clone();
    *wrong_mac.last_mut().unwrap() ^= 1;
    assert!(
        responder
            .accept(Packet::parse(&wrong_mac).unwrap(), from, now)
            .is_none()
    );
    let auth = || Packet::parse(&pending.auth).unwrap();
    assert!(responder.accept(auth(), elsewhere, now).is_none());
    let (session, ack) = responder.accept(auth(), from, now).unwrap();
    assert_eq!(ack.len(), 68);
    let Packet::Ack {
        prefix,
        observed,
        mac,
    } = Packet::parse(&ack).unwrap()
    else {
        panic!()
    };
    assert!(pending.verifies(prefix, observed, mac));
    assert!(!pending.verifies(prefix, &wire::address(elsewhere), mac));
    assert_eq!(wire::decode_address(observed), from);
    let (duplicate, ack2) = responder
        .accept(auth(), from, now + Duration::from_secs(5))
        .unwrap();
    assert_eq!(duplicate.id(), session.id());
    assert_eq!(ack2, ack);
    assert!(
        responder
            .accept(auth(), from, now + Duration::from_secs(10))
            .is_none()
    );
}

fn session_pair(now: Instant) -> (Session, Session) {
    let a: SocketAddr = "[::1]:1000".parse().unwrap();
    let b: SocketAddr = "[::1]:2000".parse().unwrap();
    let client = Session::new(
        [2; 16],
        [3; 32],
        b,
        Secret::new([4; 32]),
        Secret::new([5; 32]),
        now + Duration::from_secs(30),
    );
    let server = Session::new(
        [2; 16],
        [1; 32],
        a,
        Secret::new([5; 32]),
        Secret::new([4; 32]),
        now,
    );
    (client, server)
}

#[test]
fn unanswered_ack_probe_retires_after_one_round() {
    let now = Instant::now();
    let later = |s| now + Duration::from_secs(s);
    let (_, mut server) = session_pair(now);
    server.start_ack_probe(now);
    assert_eq!(server.deadline(), later(15));
    assert!(matches!(server.tick(later(15)), Timer::Send(_)));
    assert_eq!(server.deadline(), later(30));
    assert!(!server.expired(later(29)));
    assert!(server.expired(later(30)));
    assert!(matches!(server.tick(later(30)), Timer::Retire));
}

#[test]
fn records_and_liveness_share_one_session() {
    let now = Instant::now();
    let later = |s| now + Duration::from_secs(s);
    let (mut client, mut server) = session_pair(now);
    let a = server.peer_addr();
    let b = client.peer_addr();
    let data = client.data(&[0, 255]);
    assert!(receive(&mut server, b, &data, now).is_none());
    for offset in [0, 1, 2, 18, 42, data.len() - 1] {
        let mut altered = data.clone();
        altered[offset] ^= 1;
        assert!(receive(&mut server, a, &altered, now).is_none());
    }
    assert!(matches!(receive(&mut server, a, &data, now), Some(Incoming::Data(d)) if d == [0,255]));
    let ping = server.start_ack_probe(now);
    assert_eq!(ping.len(), 74);
    let Some(Incoming::Reply(pong)) = receive(&mut client, b, &ping, now) else {
        panic!()
    };
    assert!(matches!(server.tick(later(14)), Timer::Wait));
    let Timer::Send(retry) = server.tick(later(15)) else {
        panic!()
    };
    assert_ne!(ping, retry);
    let Some(Incoming::Reply(retry_pong)) = receive(&mut client, b, &retry, later(15)) else {
        panic!()
    };
    receive(&mut server, a, &pong, later(16)); // Either copy answers the same probe.
    let Timer::Send(next) = server.tick(later(30)) else {
        panic!()
    };
    let Some(Incoming::Reply(late)) = receive(&mut client, b, &next, later(30)) else {
        panic!()
    };
    receive(&mut server, a, &retry_pong, later(31)); // Stale token.
    assert!(matches!(server.tick(later(45)), Timer::Send(_)));
    // The expired token cannot reset the miss even if the timer runs second.
    receive(&mut server, a, &late, later(60));
    assert!(matches!(server.tick(later(60)), Timer::Send(_)));
    assert!(matches!(
        receive(&mut server, a, &client.data(&[1]), later(61)),
        Some(Incoming::Data(_))
    ));
    assert!(matches!(server.tick(later(75)), Timer::Send(_)));
    assert!(!server.expired(later(89)));
    assert!(receive(&mut server, a, &data, later(90)).is_none());
    assert!(matches!(server.tick(later(90)), Timer::Retire));
}

#[test]
fn only_a_current_pong_resets_consecutive_misses() {
    let now = Instant::now();
    let later = |s| now + Duration::from_secs(s);
    let (mut client, mut server) = session_pair(now);
    let a = server.peer_addr();
    let b = client.peer_addr();
    assert_eq!(client.deadline(), later(30));
    let Timer::Send(first) = client.tick(later(30)) else {
        panic!()
    };
    let Some(Incoming::Reply(late)) = receive(&mut server, a, &first, later(30)) else {
        panic!()
    };
    assert!(matches!(client.tick(later(45)), Timer::Send(_)));
    let Timer::Send(second) = client.tick(later(60)) else {
        panic!()
    };
    receive(&mut client, b, &late, later(61));
    assert_eq!(client.deadline(), later(75));
    let Some(Incoming::Reply(pong)) = receive(&mut server, a, &second, later(62)) else {
        panic!()
    };
    receive(&mut client, b, &pong, later(63));
    assert_eq!(client.deadline(), later(90));
    // The successful second round lets the client miss a full round again.
    for seconds in [90, 105, 120, 135] {
        assert!(matches!(client.tick(later(seconds)), Timer::Send(_)));
    }
    assert!(matches!(client.tick(later(150)), Timer::Retire));
}
