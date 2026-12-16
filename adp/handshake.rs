use crate::{
    crypto::{Identity, PublicKey, Secret, mac, open, random, seal},
    session::Session,
    wire::{self, ACK, AUTH, AppId, CHALLENGE, Ciphertext, Cookie, INIT, Packet, SessionId},
};
use ml_kem::kem::{Decapsulate, Encapsulate};
use std::{net::SocketAddr, time::Duration};
use subtle::ConstantTimeEq;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// Keeping the previous key guarantees at least one full epoch of validity.
pub(crate) const COOKIE_EPOCH: Duration = Duration::from_secs(5);

fn intermediate(
    ss_a: &[u8],
    app: &AppId,
    a: &[u8; 32],
    b: &[u8; 32],
    nonce: &[u8; 16],
    ct: &[u8],
) -> Secret {
    mac(ss_a, b"k", &[app, a, b, nonce, ct])
}

struct Keys {
    sid: SessionId,
    a2b: Secret,
    b2a: Secret,
    auth: Secret,
}

impl Keys {
    fn derive(
        k: &[u8],
        ss_b: &[u8],
        cookie: &Cookie,
        app: &AppId,
        a: &[u8; 32],
        b: &[u8; 32],
        ct: &[u8],
    ) -> Self {
        let mut input = Zeroizing::new([0u8; 64]);
        input[..32].copy_from_slice(k);
        input[32..].copy_from_slice(ss_b);
        let master = mac(&*input, b"master", &[cookie, app, a, b, ct]);
        let expand = |purpose: &[u8]| mac(master.as_ref(), purpose, &[]);
        let mut sid = [0; 16];
        sid.copy_from_slice(&expand(b"sid")[..16]);
        Self {
            sid,
            a2b: expand(b"a2b"),
            b2a: expand(b"b2a"),
            auth: expand(b"auth"),
        }
    }

    fn client_mac(&self, cookie: &Cookie, ct: &[u8]) -> Secret {
        mac(self.auth.as_ref(), b"cauth", &[cookie, ct])
    }

    fn server_mac(&self, prefix: &[u8], observed: &[u8]) -> Secret {
        mac(self.auth.as_ref(), b"sack", &[prefix, observed, &self.sid])
    }
}

pub(crate) struct Initiator<'a> {
    pub identity: &'a Identity,
    pub server: &'a PublicKey,
    pub app: AppId,
}

impl Initiator<'_> {
    pub fn init(&self, nonce: &[u8; 16]) -> Vec<u8> {
        wire::packet(
            INIT,
            &[
                &self.app,
                &self.server.id[..14],
                nonce,
                &self.identity.public.to_bytes(),
            ],
        )
    }

    pub fn answer(&self, nonce: &[u8; 16], cookie: &Cookie, ct_a: &Ciphertext) -> Pending {
        let a = &self.identity.public.id;
        let b = &self.server.id;
        let ss_a = Zeroizing::new(self.identity.key.decapsulate(ct_a.into()));
        let k = intermediate(&ss_a, &self.app, a, b, nonce, ct_a);
        let (ct_b, ss_b) = self.server.key.encapsulate();
        let ss_b = Zeroizing::new(ss_b);
        let keys = Keys::derive(k.as_ref(), &ss_b, cookie, &self.app, a, b, &ct_b);
        let auth = wire::packet(
            AUTH,
            &[cookie, &ct_b, keys.client_mac(cookie, &ct_b).as_ref()],
        );
        Pending {
            keys,
            prefix: cookie[..16].try_into().unwrap(),
            auth,
        }
    }
}

pub(crate) struct Pending {
    keys: Keys,
    prefix: [u8; 16],
    pub auth: Vec<u8>,
}

impl Pending {
    pub fn verifies(&self, prefix: &[u8; 16], observed: &[u8; 18], tag: &[u8; 32]) -> bool {
        prefix == &self.prefix && bool::from(self.keys.server_mac(prefix, observed).ct_eq(tag))
    }

    pub fn finish(self, peer_id: [u8; 32], addr: SocketAddr, now: Instant) -> Session {
        let k = self.keys;
        Session::new(
            k.sid,
            peer_id,
            addr,
            k.a2b,
            k.b2a,
            now + Duration::from_secs(30),
        )
    }
}

/// Only global state until a cookie and its client MAC have both verified.
pub(crate) struct Responder {
    identity: Identity,
    app: AppId,
    origin: Instant,
    epoch: u64,
    current: Secret,
    previous: Option<Secret>,
}

impl Responder {
    pub fn new(identity: Identity, app: AppId, now: Instant) -> Self {
        Self {
            identity,
            app,
            origin: now,
            epoch: 0,
            current: Secret::new(random()),
            previous: None,
        }
    }

    pub fn rotate(&mut self, now: Instant) {
        let epoch = (now - self.origin).as_secs() / COOKIE_EPOCH.as_secs();
        if epoch != self.epoch {
            let old = std::mem::replace(&mut self.current, Secret::new(random()));
            self.previous = (epoch == self.epoch + 1).then_some(old);
            self.epoch = epoch;
        }
    }

    fn cookie_aad(&self, addr: SocketAddr) -> Vec<u8> {
        [self.app.as_slice(), &wire::address(addr)].concat()
    }

    pub fn challenge(
        &mut self,
        init: Packet<'_>,
        addr: SocketAddr,
        now: Instant,
    ) -> Option<Vec<u8>> {
        self.rotate(now);
        let Packet::Init {
            app,
            hint,
            nonce,
            pk,
        } = init
        else {
            return None;
        };
        let b = &self.identity.public.id;
        if app != &self.app || hint != &b[..14] {
            return None;
        }
        let peer = PublicKey::from_bytes(pk).ok()?;
        let (ct_a, ss_a) = peer.key.encapsulate();
        let ss_a = Zeroizing::new(ss_a);
        let k = intermediate(&ss_a, app, &peer.id, b, nonce, &ct_a);
        let mut contents = Zeroizing::new([0u8; 64]);
        contents[..32].copy_from_slice(&peer.id);
        contents[32..].copy_from_slice(k.as_ref());
        let cookie = seal(&self.current, &self.cookie_aad(addr), &*contents);
        Some(wire::packet(CHALLENGE, &[nonce, &cookie, &ct_a]))
    }

    pub fn accept(
        &mut self,
        auth: Packet<'_>,
        addr: SocketAddr,
        now: Instant,
    ) -> Option<(Session, Vec<u8>)> {
        self.rotate(now);
        let Packet::Auth { cookie, ct, mac } = auth else {
            return None;
        };
        let aad = self.cookie_aad(addr);
        let plain = Zeroizing::new(
            open(&self.current, &aad, cookie)
                .or_else(|| open(self.previous.as_ref()?, &aad, cookie))?,
        );
        let (a, k) = plain.split_first_chunk::<32>()?;
        let ss_b = Zeroizing::new(self.identity.key.decapsulate(ct.into()));
        let keys = Keys::derive(k, &ss_b, cookie, &self.app, a, &self.identity.public.id, ct);
        if !bool::from(keys.client_mac(cookie, ct).ct_eq(mac)) {
            return None;
        }
        let prefix = &cookie[..16];
        let observed = wire::address(addr);
        let ack = wire::packet(
            ACK,
            &[
                prefix,
                &observed,
                keys.server_mac(prefix, &observed).as_ref(),
            ],
        );
        let session = Session::new(keys.sid, *a, addr, keys.b2a, keys.a2b, now);
        Some((session, ack))
    }
}

#[test]
fn master_binds_app_id_even_with_the_same_intermediate_key() {
    let cookie = [3; 104];
    let ct_b = [6; 1088];
    let derive =
        |app: &AppId| Keys::derive(&[1; 32], &[2; 32], &cookie, app, &[4; 32], &[5; 32], &ct_b);
    let first = derive(b"com.acme.echo/v1");
    let second = derive(b"com.acme.echo/v2");

    assert_ne!(first.sid, second.sid);
    assert_ne!(
        first.client_mac(&cookie, &ct_b),
        second.client_mac(&cookie, &ct_b)
    );
    assert_ne!(
        first.server_mac(&cookie[..16], &[0; 18]),
        second.server_mac(&cookie[..16], &[0; 18])
    );
}
