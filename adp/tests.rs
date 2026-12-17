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
    let mut responder =
        Responder::new(server, APP, [identity.public_key().clone()], Instant::now());
    let peer = async {
        let mut buf = [0; 1232];
        let (size, from) = socket.recv_from(&mut buf).await.unwrap();
        let first = buf[..size].to_vec();
        socket.connect(from).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap(); // First INIT was lost.
        assert_eq!(&buf[2..18], &first[2..18]);
        assert_ne!(&buf[18..34], &first[18..34]);
        assert_ne!(&buf[34..size], &first[34..]);
        let nonce = buf[18..34].to_vec();
        let challenge = responder
            .challenge(Packet::parse(&buf[..size]).unwrap(), from, Instant::now())
            .unwrap();
        let challenge_sent = Instant::now();
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        let auth = buf[..size].to_vec();
        let old_ack = responder
            .acknowledge(Packet::parse(&auth).unwrap(), from, Instant::now())
            .unwrap()
            .to_vec();
        let abandoned = *responder.sessions.keys().next().unwrap();
        // Withhold ACK through the first two timeouts to exercise backoff.
        for seconds in [1, 3] {
            let size = socket.recv(&mut buf).await.unwrap();
            assert!(challenge_sent.elapsed() >= Duration::from_secs(seconds));
            assert_eq!(&buf[..size], auth);
        }
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..size], auth);

        // The AUTH window has closed. Start a fresh exchange.
        let size = socket.recv(&mut buf).await.unwrap();
        let init = Packet::parse(&buf[..size]).unwrap();
        assert!(matches!(init, Packet::Init { .. }));
        assert_ne!(&buf[18..34], nonce);
        let challenge = responder.challenge(init, from, Instant::now()).unwrap();
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        let ack = responder
            .acknowledge(Packet::parse(&buf[..size]).unwrap(), from, Instant::now())
            .unwrap();
        socket.send(&old_ack).await.unwrap();
        socket.send(ack).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        let Packet::Record(pong) = Packet::parse(&buf[..size]).unwrap() else {
            panic!()
        };
        assert_eq!(pong.kind, wire::PONG);
        assert_ne!(*pong.sid, abandoned);
        let session = responder.sessions.get_mut(pong.sid).unwrap();
        assert!(!session.confirmed());
        session.receive(from, pong, Instant::now());
        assert!(session.confirmed());
        session.id()
    };
    timeout(Duration::from_secs(10), async {
        let (client, id) = tokio::join!(crate::Client::connect(addr, &identity, &pin, APP), peer);
        assert_eq!(client.unwrap().session_id(), id);
    })
    .await
    .unwrap();
}

fn setup<'a>(
    client: &'a Identity,
    pin: &'a PublicKey,
    peers: impl IntoIterator<Item = PublicKey>,
    now: Instant,
) -> (Initiator<'a>, Responder) {
    let initiator = Initiator::new(client, pin, APP);
    let responder = Responder::new(Identity::from_seed(&[9; 64]), APP, peers, now);
    (initiator, responder)
}

fn answer<'a>(
    attempt: crate::handshake::Attempt<'a>,
    challenge: &[u8],
) -> crate::handshake::Pending<'a> {
    let Packet::Challenge { nonce, cookie, ct } = Packet::parse(challenge).unwrap() else {
        panic!()
    };
    assert_eq!(*nonce, attempt.nonce);
    attempt.answer(cookie, ct)
}

#[test]
fn cookie_issued_just_before_rotation_survives_one_full_epoch() {
    let client = Identity::from_seed(&[1; 64]);
    let pin = Identity::from_seed(&[9; 64]);
    let start = Instant::now();
    let issued = start + Duration::from_millis(4999);
    let from = "127.0.0.1:1000".parse().unwrap();
    let (initiator, mut responder) = setup(
        &client,
        pin.public_key(),
        [client.public_key().clone()],
        start,
    );
    let attempt = initiator.start();
    let challenge = responder
        .challenge(Packet::parse(&attempt.init).unwrap(), from, issued)
        .unwrap();
    let pending = answer(attempt, &challenge);
    let auth = || Packet::parse(&pending.auth).unwrap();
    assert!(
        responder
            .acknowledge(auth(), from, issued + Duration::from_secs(5))
            .is_some()
    );
    assert!(
        responder
            .acknowledge(auth(), from, start + Duration::from_secs(10))
            .is_none()
    );
}

#[test]
fn unknown_or_ambiguous_references_do_not_create_sessions() {
    let client = Identity::from_seed(&[1; 64]);
    let pin = Identity::from_seed(&[9; 64]);
    let now = Instant::now();
    let from = "127.0.0.1:1000".parse().unwrap();
    let key = client.public_key().clone();
    for peers in [vec![pin.public_key().clone()], vec![key.clone(), key]] {
        let (initiator, mut responder) = setup(&client, pin.public_key(), peers, now);
        let attempt = initiator.start();
        let challenge = responder
            .challenge(Packet::parse(&attempt.init).unwrap(), from, now)
            .unwrap();
        let pending = answer(attempt, &challenge);
        assert!(
            responder
                .acknowledge(Packet::parse(&pending.auth).unwrap(), from, now)
                .is_none()
        );
        assert!(responder.sessions.is_empty());
    }
}

#[test]
fn knowing_a_valid_reference_only_creates_pending_state() {
    let victim = Identity::from_seed(&[1; 64]);
    let pin = Identity::from_seed(&[9; 64]);
    let mut sender = Identity::from_seed(&[2; 64]);
    // Send the public reference for a key the sender does not possess.
    sender.public = victim.public_key().clone();
    let now = Instant::now();
    let from = "127.0.0.1:1000".parse().unwrap();
    let (initiator, mut responder) = setup(
        &sender,
        pin.public_key(),
        [victim.public_key().clone()],
        now,
    );
    let attempt = initiator.start();
    let challenge = responder
        .challenge(Packet::parse(&attempt.init).unwrap(), from, now)
        .unwrap();
    let pending = answer(attempt, &challenge);
    let ack = responder
        .acknowledge(Packet::parse(&pending.auth).unwrap(), from, now)
        .unwrap();
    assert!(
        pending
            .finish(Packet::parse(ack).unwrap(), from, now)
            .is_none()
    );
    let session = responder.sessions.values().next().unwrap();
    assert!(!session.confirmed());
    assert!(session.expired(now + Duration::from_secs(30)));
}

fn check_length(bytes: &[u8], len: usize) {
    assert_eq!(bytes.len(), len);
    assert!(Packet::parse(&bytes[..len - 1]).is_none());
    assert!(Packet::parse(&[bytes, &[0]].concat()).is_none());
}

#[test]
fn handshake_binds_keys_application_and_endpoint() {
    let client = Identity::from_seed(&[7; 64]);
    let pin = Identity::from_seed(&[9; 64]);
    let now = Instant::now();
    let from = "127.0.0.1:1000".parse().unwrap();
    let elsewhere = "127.0.0.1:1001".parse().unwrap();
    let (initiator, mut responder) = setup(
        &client,
        pin.public_key(),
        [client.public_key().clone()],
        now,
    );
    let attempt = initiator.start();
    let init = &attempt.init;
    check_length(init, 1218);
    assert_eq!(&init[18..34], &attempt.nonce);
    assert_ne!(&init[34..], &client.public_key().to_bytes());
    assert_ne!(&init[34..], &initiator.start().init[34..]);
    let legacy = wire::packet(
        wire::INIT,
        &[&APP, &pin.public_key().id()[..14], &init[18..]],
    );
    assert!(Packet::parse(&legacy).is_none());
    for wrong in [
        Initiator::new(&client, pin.public_key(), *b"com.acme.echo/v2"),
        Initiator::new(&client, client.public_key(), APP),
    ] {
        let wrong = wrong.start().init;
        assert_ne!(&init[2..18], &wrong[2..18]);
        assert!(
            responder
                .challenge(Packet::parse(&wrong).unwrap(), from, now)
                .is_none()
        );
    }
    let mut invalid = init.clone();
    invalid[34..36].fill(0xff);
    assert!(
        responder
            .challenge(Packet::parse(&invalid).unwrap(), from, now)
            .is_none()
    );

    let challenge = responder
        .challenge(Packet::parse(init).unwrap(), from, now)
        .unwrap();
    check_length(&challenge, 1210);
    assert!(responder.sessions.is_empty());
    let pending = answer(attempt, &challenge);
    check_length(&pending.auth, 1226);
    assert_ne!(
        &pending.auth[1194..1210],
        client.public_key().identity_ref()
    );
    let auth = || Packet::parse(&pending.auth).unwrap();
    for offset in [2, 26, 105, 106, 1194, 1225] {
        let mut wrong = pending.auth.clone();
        wrong[offset] ^= 1;
        assert!(
            responder
                .acknowledge(Packet::parse(&wrong).unwrap(), from, now)
                .is_none()
        );
    }
    assert!(responder.acknowledge(auth(), elsewhere, now).is_none());
    assert!(responder.sessions.is_empty());
    let ack = responder.acknowledge(auth(), from, now).unwrap().to_vec();
    check_length(&ack, 1212);
    assert_eq!(&ack[2..18], &pending.auth[2..18]);
    assert!(Packet::parse(&ack[..68]).is_none());
    for offset in [2, 18, 42, 1130, 1148, 1164, 1211] {
        let mut wrong = ack.clone();
        wrong[offset] ^= 1;
        assert!(
            pending
                .finish(Packet::parse(&wrong).unwrap(), elsewhere, now)
                .is_none()
        );
    }
    let established = pending
        .finish(Packet::parse(&ack).unwrap(), elsewhere, now)
        .unwrap();
    assert_eq!(established.observed, from);
    let sid = established.session.id();
    let later = now + Duration::from_secs(5);
    assert_eq!(responder.acknowledge(auth(), from, later).unwrap(), ack);
    assert!(responder.acknowledge(auth(), elsewhere, later).is_none());
    let mut conflict = pending.auth.clone();
    conflict[106] ^= 1;
    assert!(
        responder
            .acknowledge(Packet::parse(&conflict).unwrap(), from, later)
            .is_none()
    );
    assert_eq!(responder.sessions.len(), 1);
    let session = responder.sessions.get_mut(&sid).unwrap();
    assert!(!session.confirmed());
    assert_eq!(session.deadline(), now + Duration::from_secs(15));
    let pong = established.session.pong(&established.token);
    receive(session, from, &pong, later);
    assert!(session.confirmed());
    assert_eq!(session.deadline(), later + Duration::from_secs(30));
    assert_eq!(responder.acknowledge(auth(), from, later).unwrap(), ack);
    assert!(responder.sessions[&sid].confirmed());
    responder.sessions.remove(&sid);
    assert!(responder.acknowledge(auth(), from, later).is_none());
    assert!(responder.sessions.is_empty());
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

fn session_pair(now: Instant) -> (Session, Session) {
    let a: SocketAddr = "[::1]:1000".parse().unwrap();
    let b: SocketAddr = "[::1]:2000".parse().unwrap();
    let client = Session::new(
        [2; 16],
        [3; 32],
        b,
        Secret::new([4; 32]),
        Secret::new([5; 32]),
        now,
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
    server.await_confirmation([1; 16]);
    assert_eq!(server.deadline(), later(15));
    assert!(matches!(server.tick(later(15)), Timer::Send(_)));
    assert_eq!(server.deadline(), later(30));
    assert!(!server.expired(later(29)));
    assert!(server.expired(later(30)));
    assert!(matches!(server.tick(later(30)), Timer::Retire));
}

#[test]
fn only_data_or_the_ack_token_can_confirm_a_pending_session() {
    let now = Instant::now();
    let later = |s| now + Duration::from_secs(s);
    let (mut client, mut server) = session_pair(now);
    let a = server.peer_addr();
    let b = client.peer_addr();
    server.await_confirmation([1; 16]);
    let data = client.data(&[0, 255]);
    assert!(receive(&mut server, b, &data, now).is_none());
    for offset in [0, 1, 2, 18, 42, data.len() - 1] {
        let mut altered = data.clone();
        altered[offset] ^= 1;
        assert!(receive(&mut server, a, &altered, now).is_none());
    }
    receive(&mut server, a, &client.pong(&[2; 16]), now);
    assert!(!server.confirmed());
    assert!(matches!(server.tick(later(14)), Timer::Wait));
    let Timer::Send(retry) = server.tick(later(15)) else {
        panic!()
    };
    assert_eq!(retry.len(), 74);
    assert!(receive(&mut server, a, &retry, later(15)).is_none());
    let Some(Incoming::Reply(pong)) = receive(&mut client, b, &retry, later(15)) else {
        panic!()
    };
    receive(&mut server, a, &pong, later(16));
    assert!(server.confirmed());
    assert_eq!(server.deadline(), later(46));
    assert!(matches!(server.tick(later(46)), Timer::Send(_)));

    let (mut client, mut server) = session_pair(now);
    server.await_confirmation([1; 16]);
    let Timer::Send(ping) = client.tick(later(30)) else {
        panic!()
    };
    assert!(receive(&mut server, a, &ping, now).is_none());
    assert!(!server.confirmed());
    let data = client.data(&[0, 255]);
    for _ in 0..2 {
        assert!(
            matches!(receive(&mut server, a, &data, later(1)), Some(Incoming::Data(d)) if d == [0, 255])
        );
        assert!(server.confirmed());
    }
    assert_eq!(server.deadline(), later(31));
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
    let Timer::Send(retry) = client.tick(later(45)) else {
        panic!()
    };
    assert_ne!(retry, first);
    receive(&mut client, b, &late, later(60));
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
    let data = server.data(b"still here");
    assert!(matches!(
        receive(&mut client, b, &data, later(149)),
        Some(Incoming::Data(_))
    ));
    assert!(receive(&mut client, b, &data, later(150)).is_none());
    assert!(matches!(client.tick(later(150)), Timer::Retire));
}

// Build the responder's transcript from wire bytes, independently of Schedule.
// Two implementations that hash the same wrong fields would still echo data.
#[test]
fn initiator_matches_the_specification_and_checks_the_inner_mac() {
    use crate::crypto::{hash, mac, open, open_with_nonce, seal_with_nonce};
    use ml_kem::{Decapsulate, Encapsulate};

    let client = Identity::from_seed(&[4; 64]);
    let server = Identity::from_seed(&[8; 64]);
    let a = client.public_key().id();
    let b = server.public_key().id();
    let attempt = Initiator::new(&client, server.public_key(), APP).start();
    let target = hash(&[b"ADP-target\x01", &APP, b]);
    assert_eq!(&attempt.init[2..18], &target[..16]);
    let epk = PublicKey::from_bytes(&attempt.init[34..]).unwrap();
    let (ct_e, ss_e) = epk.key.encapsulate();
    let t_e = hash(&[&attempt.init, &ct_e]);
    let k_e = mac(&ss_e, b"ephemeral", &[&t_e, b]);
    let cookie = [0x33; 104];
    let pending = attempt.answer(&cookie, (&ct_e).into());
    let auth = pending.auth.as_slice();
    assert_eq!(&auth[2..106], &cookie);
    let ct_b: &[u8; 1088] = auth[106..1194].try_into().unwrap();
    let ss_b = server.key.decapsulate(ct_b.into());
    let aad_r = &auth[..1194];
    let t_b = hash(&[&t_e, &APP, b, aad_r]);
    let k_b = mac(&[k_e.as_slice(), &ss_b].concat(), b"responder", &[&t_b]);
    let k_ref = mac(k_b.as_ref(), b"reference", &[]);
    let nonce = mac(k_b.as_ref(), b"reference-nonce", &[]);
    let reference = open_with_nonce(
        &k_ref,
        nonce[..24].try_into().unwrap(),
        aad_r,
        &auth[1194..],
    )
    .unwrap();
    assert_eq!(reference, a[..16]);
    let k_ack = mac(k_b.as_ref(), b"ack", &[]);

    let (ct_a, ss_a) = client.public_key().key.encapsulate();
    let observed = wire::address("127.0.0.1:7777".parse().unwrap());
    let token = [0x55; 16];
    let aad = [&[1, 4][..], &cookie[..16]].concat();
    let addr = "[::1]:8000".parse().unwrap();
    for valid in [false, true] {
        let nonce = [u8::from(valid); 24];
        let t_a = hash(&[
            &t_b, auth, &aad, &nonce, &ct_a, &observed, &token, &APP, a, b,
        ]);
        let master = mac(&[k_b.as_slice(), &ss_a].concat(), b"master", &[&t_a]);
        let sid = &mac(master.as_ref(), b"sid", &[])[..16];
        let mut tag = mac(master.as_ref(), b"sack", &[&t_a, sid]);
        if !valid {
            tag[0] ^= 1;
        }
        let plain = [ct_a.as_slice(), &observed, &token, tag.as_ref()].concat();
        let body = seal_with_nonce(&k_ack, &nonce, &aad, &plain);
        let ack = [aad.as_slice(), &nonce, &body].concat();
        let established = pending.finish(Packet::parse(&ack).unwrap(), addr, Instant::now());
        if !valid {
            assert!(established.is_none());
            continue;
        }
        let established = established.unwrap();
        assert_eq!(established.token, token);
        assert_eq!(established.session.id(), sid);
        let data = established.session.data(b"first");
        assert_eq!(&data[2..18], sid);
        let key = mac(master.as_ref(), b"a2b", &[]);
        assert_eq!(open(&key, &data[..18], &data[18..]).unwrap(), b"first");
    }
}

#[tokio::test]
async fn server_hides_pending_sessions_and_delivers_the_confirming_datagram() {
    use crate::Server;
    use tokio::{net::UdpSocket, time::timeout};

    async fn exchange(socket: &UdpSocket, server: &mut Server, packet: &[u8]) -> Vec<u8> {
        socket.send(packet).await.unwrap();
        let mut buf = vec![0; 1232];
        let size = tokio::select! {
            result = server.recv() => panic!("unexpected delivery {result:?}"),
            result = socket.recv(&mut buf) => result.unwrap(),
        };
        buf.truncate(size);
        buf
    }

    timeout(Duration::from_secs(3), async {
        let local = "127.0.0.1:0".parse().unwrap();
        let client = Identity::from_seed(&[1; 64]);
        let server_key = Identity::from_seed(&[2; 64]);
        let pin = server_key.public_key().clone();
        let mut server = Server::bind(local, server_key, APP, [client.public_key().clone()])
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let socket = UdpSocket::bind(local).await.unwrap();
        socket.connect(addr).await.unwrap();
        let attempt = Initiator::new(&client, &pin, APP).start();
        let challenge = exchange(&socket, &mut server, &attempt.init).await;
        let pending = answer(attempt, &challenge);
        let ack = exchange(&socket, &mut server, &pending.auth).await;
        let established = pending
            .finish(Packet::parse(&ack).unwrap(), addr, Instant::now())
            .unwrap();
        let sid = established.session.id();
        assert!(server.session(&sid).is_none());
        assert_eq!(
            server.send(&sid, b"early").await.unwrap_err().kind(),
            std::io::ErrorKind::NotConnected
        );
        let mut wrong = established.token;
        wrong[0] ^= 1;
        socket
            .send(&established.session.pong(&wrong))
            .await
            .unwrap();
        // An identical AUTH acts as a barrier and must return the original ACK.
        assert_eq!(exchange(&socket, &mut server, &pending.auth).await, ack);
        assert!(server.session(&sid).is_none());
        let data = established.session.data(b"hello");
        for _ in 0..2 {
            socket.send(&data).await.unwrap();
            assert_eq!(server.recv().await.unwrap(), (sid, b"hello".to_vec()));
            assert_eq!(
                server.session(&sid).unwrap().peer_id(),
                client.public_key().id()
            );
        }
        assert_eq!(exchange(&socket, &mut server, &pending.auth).await, ack);
        assert!(server.session(&sid).is_some());
    })
    .await
    .unwrap();
}
