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
fn kmac_matches_openssl_at_each_output_length() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    // KMAC-256 with 32 zero key bytes, empty input and ADP-<purpose> || 0x01.
    fn check<const N: usize>(purpose: &[u8], expected: &str) {
        let output = crate::crypto::mac::<N>(&[0; 32], purpose, &[]);
        assert_eq!(STANDARD.encode(output.as_slice()), expected);
    }

    check::<32>(b"auth", "bGxg749c+E7JCr3JEallYtAtSn5zwe6ejOY7U+VVfe8=");
    check::<88>(
        b"initial",
        "vE4wAcxB3+e6JpSlYlOkn9TXg63UwOKZ7o8+XVnSxJOlt5z+hg3J1r+pOI3ZEaFPo0tsXYN4DPHHrgtwhqeMPTcL0gpgvJ8gyxOWcnvTKZLBTLWFMUizDA==",
    );
    check::<96>(
        b"traffic",
        "WoeBTQMq+dX+GEeUn9Wx6YMnDKaCInxD6+uLfiPsx7SLvLLwfOoqB7JWJ+JeEgiXSU1qmQVZukono/0za+R7wh9+d4tW3AOXx1XJe0cC/TtMtB9kyYyOhXK1PAbSR8/v",
    );
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

pub(crate) fn init_packet(bytes: &[u8]) -> wire::Init<'_> {
    let Packet::Init(packet) = Packet::parse(bytes).unwrap() else {
        panic!()
    };
    packet
}
pub(crate) fn challenge_packet(bytes: &[u8]) -> wire::Challenge<'_> {
    let Packet::Challenge(packet) = Packet::parse(bytes).unwrap() else {
        panic!()
    };
    packet
}
pub(crate) fn auth_packet(bytes: &[u8]) -> wire::Auth<'_> {
    let Packet::Auth(packet) = Packet::parse(bytes).unwrap() else {
        panic!()
    };
    packet
}
pub(crate) fn ack_packet(bytes: &[u8]) -> wire::Ack<'_> {
    let Packet::Ack(packet) = Packet::parse(bytes).unwrap() else {
        panic!()
    };
    packet
}
fn keys() -> (Identity, PublicKey) {
    (
        Identity::from_seed(&[4; 64]),
        Identity::from_seed(&[9; 64]).public_key().clone(),
    )
}

fn server(peers: impl IntoIterator<Item = PublicKey>, now: Instant) -> Responder {
    Responder::new(Identity::from_seed(&[9; 64]), APP, peers, now)
}

fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    copy[at] ^= 1;
    copy
}

fn check_length(bytes: &[u8], len: usize) {
    assert_eq!(bytes.len(), len);
    assert!(len <= 1232);
    for end in 0..len {
        assert!(
            Packet::parse(&bytes[..end]).is_none(),
            "accepted {end} of {len} bytes"
        );
    }
    assert!(Packet::parse(&[bytes, &[0]].concat()).is_none());
    assert!(Packet::parse(&flip(bytes, 0)).is_none());
}

#[test]
fn no_state_until_both_checks_pass() {
    let (a, pin) = keys();
    let now = Instant::now();
    let src = addr(1111);
    let mut b = server([a.public_key().clone()], now);
    let i = Initiator::new(&a, &pin, APP);
    let attempt = i.start();
    check_length(&attempt.init, 1232);
    assert_ne!(&attempt.init[1200..1216], a.public_key().identity_ref());
    assert!(Packet::parse(&flip(&attempt.init, 1122)).is_none());
    for off in [2, 18, 34, 1200, 1231] {
        assert!(
            b.challenge(init_packet(&flip(&attempt.init, off)), src, now)
                .is_none()
        );
    }
    let wrong_target = Initiator::new(&a, a.public_key(), APP).start();
    assert!(
        b.challenge(init_packet(&wrong_target.init), src, now)
            .is_none()
    );
    let wrong = Initiator::new(&a, &pin, [1; 16]).start();
    assert!(b.challenge(init_packet(&wrong.init), src, now).is_none());
    let challenge = b.challenge(init_packet(&attempt.init), src, now).unwrap();
    check_length(&challenge, 1212);
    assert!(i.start().answer(challenge_packet(&challenge)).is_none());
    for off in [2, 26, 74, 89, 90, 1178, 1196, 1211] {
        assert!(
            attempt
                .answer(challenge_packet(&flip(&challenge, off)))
                .is_none()
        );
    }
    let pending = attempt.answer(challenge_packet(&challenge)).unwrap();
    check_length(&pending.auth, 922);
    assert_eq!(&pending.auth[2..90], &challenge[2..90]);
    for off in [2, 26, 74, 89, 90, 889, 890, 921] {
        assert!(
            b.acknowledge(auth_packet(&flip(&pending.auth, off)), src, now)
                .is_none()
        );
    }
    for other in [addr(2222), "127.0.0.2:1111".parse().unwrap()] {
        assert!(
            b.acknowledge(auth_packet(&pending.auth), other, now)
                .is_none()
        );
    }
    assert_eq!(b.state_counts(), (0, 0, 0));
    let ack = b
        .acknowledge(auth_packet(&pending.auth), src, now)
        .unwrap()
        .to_vec();
    check_length(&ack, 818);
    assert!(Packet::parse(&[&ack[..786], &[0; 16], &ack[786..]].concat()).is_none());
    assert_eq!(&ack[2..18], &pending.auth[2..18]);
    assert_eq!(b.state_counts(), (1, 0, 1));
    assert_eq!(
        ack,
        b.acknowledge(auth_packet(&pending.auth), src, now).unwrap()
    );
    assert!(
        b.acknowledge(auth_packet(&flip(&pending.auth, 137)), src, now)
            .is_none()
    );
    for off in [2, 17, 18, 785, 786, 817] {
        assert!(
            pending
                .finish(ack_packet(&flip(&ack, off)), addr(9000), now)
                .is_none()
        );
    }
    let established = pending.finish(ack_packet(&ack), addr(9000), now).unwrap();
    assert_eq!(established.observed, src);
    let client = established.session;
    let sid = client.id();
    let first = client.data(&[7; 1174]);
    assert_eq!(first.len(), 1232);
    assert_eq!(first[1], wire::DATA);
    let session = b.sessions.get_mut(&sid).unwrap();
    for off in [2, 18, 41, 42, 1216, 1231] {
        assert!(receive(session, src, &flip(&first, off), now).is_none());
    }
    assert!(receive(session, addr(2222), &first, now).is_none());
    assert!(!session.confirmed());
    assert!(matches!(receive(session,src,&first,now),Some(Incoming::Data(p)) if p == [7;1174]));
    assert_eq!(b.state_counts(), (0, 1, 1));
    assert_eq!(
        ack,
        b.acknowledge(auth_packet(&pending.auth), src, now).unwrap()
    );
    let session = b.sessions.get_mut(&sid).unwrap();
    assert_eq!(session.peer_id(), a.public_key().id());
    let data = client.data(b"payload");
    for off in [2, 18, 42, 64] {
        assert!(receive(session, src, &flip(&data, off), now).is_none());
    }
    assert!(receive(session, addr(2222), &data, now).is_none());
    assert!(receive(session, src, &session.data(b"reflected"), now).is_none());
    for _ in 0..2 {
        assert!(matches!(receive(session,src,&data,now),Some(Incoming::Data(p)) if p==b"payload"));
    }
    b.sessions.remove(&sid);
    assert!(
        b.acknowledge(auth_packet(&pending.auth), src, now)
            .is_none()
    );
}

#[test]
fn claiming_another_validators_key_cannot_charge_their_quota() {
    let (victim, pin) = keys();
    let impostor = Identity {
        key: Identity::from_seed(&[99; 64]).key,
        public: victim.public_key().clone(),
    };
    let now = Instant::now();
    let src = addr(1234);
    let mut b = server([victim.public_key().clone()], now);
    let attempt = Initiator::new(&impostor, &pin, APP).start();
    let reply = b.challenge(init_packet(&attempt.init), src, now).unwrap();
    let bad = attempt.answer(challenge_packet(&reply)).unwrap();
    assert!(b.acknowledge(auth_packet(&bad.auth), src, now).is_none());
    assert_eq!(b.state_counts(), (0, 0, 0));
    for peers in [vec![], vec![victim.public_key().clone(); 2]] {
        assert!(
            server(peers, now)
                .challenge(init_packet(&attempt.init), src, now)
                .is_none()
        );
    }
}

#[test]
fn authentication_is_per_identity_across_addresses() {
    let (a, pin) = keys();
    let other = Identity::from_seed(&[8; 64]);
    let now = Instant::now();
    let mut b = server([a.public_key().clone(), other.public_key().clone()], now);
    for port in 1u16..=10 {
        let src = SocketAddr::new(std::net::Ipv6Addr::from(u128::from(port)).into(), 1234);
        let id = if port == 10 { &other } else { &a };
        let attempt = Initiator::new(id, &pin, APP).start();
        let reply = b.challenge(init_packet(&attempt.init), src, now).unwrap();
        let pending = attempt.answer(challenge_packet(&reply)).unwrap();
        let ack = b.acknowledge(auth_packet(&pending.auth), src, now);
        assert_eq!(ack.is_some(), port != 9);
        if port == 1 {
            let ready = pending
                .finish(ack_packet(ack.unwrap()), addr(9000), now)
                .unwrap();
            let pong = ready.session.pong(&ready.token);
            let session = b.sessions.get_mut(&ready.session.id()).unwrap();
            assert!(receive(session, src, &pong, now).is_none());
            assert!(session.confirmed());
        }
    }
    assert_eq!(b.state_counts(), (8, 1, 9));
}

#[test]
fn cookie_rotation_and_pending_expiry() {
    let (a, pin) = keys();
    let now = Instant::now();
    let later = |s| now + Duration::from_secs(s);
    let src = addr(5555);
    let mut b = server([a.public_key().clone()], now);
    let attempt = Initiator::new(&a, &pin, APP).start();
    let challenge = b
        .challenge(
            init_packet(&attempt.init),
            src,
            now + Duration::from_millis(4999),
        )
        .unwrap();
    let pending = attempt.answer(challenge_packet(&challenge)).unwrap();
    let ack = b
        .acknowledge(auth_packet(&pending.auth), src, later(9))
        .unwrap()
        .to_vec();
    assert!(
        b.acknowledge(auth_packet(&pending.auth), src, later(10))
            .is_none()
    );
    let established = pending
        .finish(ack_packet(&ack), addr(9000), later(9))
        .unwrap();
    let first = established.session.data(&[]);
    let session = b.sessions.get_mut(&established.session.id()).unwrap();
    assert!(matches!(session.tick(later(23)), Timer::Wait));
    assert!(matches!(session.tick(later(24)), Timer::Send(p) if p[1] == wire::PING));
    assert!(matches!(session.tick(later(25)), Timer::Wait));
    assert!(receive(session, src, &first, later(39)).is_none());
    assert!(matches!(session.tick(later(39)), Timer::Retire));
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
fn only_data_or_the_derived_token_can_confirm_a_pending_session() {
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
            .challenge(init_packet(&buf[..size]), from, Instant::now())
            .unwrap();
        let challenge_sent = Instant::now();
        socket
            .send(&flip(&challenge, challenge.len() - 1))
            .await
            .unwrap();
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        let auth = buf[..size].to_vec();
        let old_ack = responder
            .acknowledge(auth_packet(&auth), from, Instant::now())
            .unwrap()
            .to_vec();
        assert_eq!(responder.state_counts(), (1, 0, 1));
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
        let init = init_packet(&buf[..size]);
        assert_ne!(&buf[18..34], nonce);
        let challenge = responder.challenge(init, from, Instant::now()).unwrap();
        socket.send(&challenge).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        let ack = responder
            .acknowledge(auth_packet(&buf[..size]), from, Instant::now())
            .unwrap();
        socket.send(&old_ack).await.unwrap();
        socket.send(ack).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        assert_eq!(size, 1232);
        assert_eq!(buf[1], wire::DATA);
        let sid: wire::SessionId = buf[2..18].try_into().unwrap();
        // Drop the first DATA and trigger the initial probe without
        // waiting 15 wall-clock seconds. Only a PONG should follow.
        let session = responder.sessions.get_mut(&sid).unwrap();
        let Timer::Send(ping) = session.tick(session.deadline()) else {
            panic!()
        };
        socket.send(&ping).await.unwrap();
        let size = socket.recv(&mut buf).await.unwrap();
        assert_eq!(size, 74);
        assert_eq!(buf[1], wire::PONG);
        assert!(receive(session, from, &buf[..size], Instant::now()).is_none());
        assert!(session.confirmed());
        sid
    };
    timeout(Duration::from_secs(10), async {
        let (client, id) = tokio::join!(
            crate::Client::connect_with_data(addr, &identity, &pin, APP, &[42; 1174]),
            peer
        );
        assert_eq!(client.unwrap().session_id(), id);
    })
    .await
    .unwrap();
}

// Independently reconstruct the key schedule from the wire so matching
// mistakes at both endpoints cannot pass a loopback test.
#[test]
fn initiator_matches_wire_equations() {
    use crate::crypto::{hash, mac, open, open_with_nonce, seal_with_nonce};
    use ml_kem::{Decapsulate, Encapsulate};
    use tiny_keccak::{Hasher, Kmac};
    let (a, pin) = keys();
    let b = Identity::from_seed(&[9; 64]);
    let attempt = Initiator::new(&a, &pin, APP).start();
    let init = &attempt.init;
    let id_a = a.public_key().id();
    let id_b = pin.id();
    assert_eq!(&init[2..18], &hash(&[b"ADP-target\x01", &APP, id_b])[..16]);
    assert_eq!(&init[1122..1200], &[0; 78]);
    let ct_b: &wire::Ciphertext = init[34..1122].try_into().unwrap();
    let sb = b.key.decapsulate(ct_b.into());
    let mut initial = [0; 88];
    Kmac::v256(&sb, b"ADP-initial\x01").finalize(&mut initial);
    let kr = Secret::new(initial[..32].try_into().unwrap());
    let nr = initial[32..56].try_into().unwrap();
    let kc = Secret::new(initial[56..].try_into().unwrap());
    let r = open_with_nonce(&kr, nr, &init[..1200], &init[1200..]).unwrap();
    assert_eq!(r, &id_a[..16]);
    let (ct_a, sa) = a.public_key().key.encapsulate();
    let src = wire::address(addr(4040));
    let cookie = [3; 88];
    let nc: &[u8; 24] = cookie[..24].try_into().unwrap();
    let t = hash(&[init, &ct_a, &src, nc, &APP, id_a, id_b]);
    let early = mac::<32>(&[sa.as_slice(), sb.as_slice()].concat(), b"auth", &[&t]);
    let mut challenge = wire::packet(wire::CHALLENGE, &[&cookie]);
    let plain = [ct_a.as_slice(), &src].concat();
    let aad = [challenge.as_slice(), init.as_slice()].concat();
    // Keep the key and header fixed, omitting or changing only the local INIT.
    for wrong in [challenge.clone(), flip(&aad, aad.len() - 1)] {
        let mut bad = challenge.clone();
        bad.extend(seal_with_nonce(&kc, nc, &wrong, &plain));
        assert!(attempt.answer(challenge_packet(&bad)).is_none());
    }
    challenge.extend(seal_with_nonce(&kc, nc, &aad, &plain));
    let pending = attempt.answer(challenge_packet(&challenge)).unwrap();
    let h_auth = hash(&[&pending.auth[..890]]);
    assert_eq!(
        &pending.auth[890..],
        mac::<32>(early.as_ref(), b"client", &[&h_auth, &APP, id_a, id_b]).as_ref()
    );
    use ml_kem::{EncapsulationKey512, TryKeyInit};
    let epk = EncapsulationKey512::new_from_slice(&pending.auth[90..890]).unwrap();
    let (ct_e, ss_e) = epk.encapsulate();
    let mut ack = wire::packet(wire::ACK, &[&cookie[..16], &ct_e]);
    let t_final = hash(&[&h_auth, &pending.auth[890..], &ack]);
    let master = mac::<32>(
        &[early.as_slice(), ss_e.as_slice()].concat(),
        b"master",
        &[&t_final],
    );
    let mut traffic = [0; 96];
    Kmac::v256(master.as_ref(), b"ADP-traffic\x01").finalize(&mut traffic);
    let tx = Secret::new(traffic[..32].try_into().unwrap());
    let rx = Secret::new(traffic[32..64].try_into().unwrap());
    let sid = &traffic[64..80];
    let token = &traffic[80..];
    let tag = mac::<32>(master.as_ref(), b"server", &[&t_final, sid]);
    ack.extend_from_slice(tag.as_ref());
    let ready = pending
        .finish(ack_packet(&ack), addr(5050), Instant::now())
        .unwrap();
    assert_eq!(ready.token, token);
    assert_eq!(ready.session.id(), sid);
    let first = ready.session.data(b"test");
    assert_eq!(open(&tx, &first[..18], &first[18..]).unwrap(), b"test");
    let header = wire::packet(wire::DATA, &[sid]);
    let nonce = [7; 24];
    let sealed = seal_with_nonce(&rx, &nonce, &header, b"reply");
    let record = wire::packet(wire::DATA, &[sid, &nonce, &sealed]);
    let mut session = ready.session;
    assert!(
        matches!(receive(&mut session, addr(5050), &record, Instant::now()),
        Some(Incoming::Data(p)) if p == b"reply")
    );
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
        let pending = attempt.answer(challenge_packet(&challenge)).unwrap();
        let ack = exchange(&socket, &mut server, &pending.auth).await;
        let established = pending
            .finish(ack_packet(&ack), addr, Instant::now())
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
