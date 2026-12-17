use crate::{
    crypto::{Identity, PublicKey, Secret, hash, mac, open_with_nonce, random, seal_with_nonce},
    session::Session,
    wire::{self, ACK, AUTH, AppId, CHALLENGE, Cookie, INIT, Packet, REF_AAD_LEN, SessionId},
};
use ml_kem::{
    Decapsulate, DecapsulationKey512, Encapsulate, EncapsulationKey512, Generate, KeyExport,
    TryKeyInit,
};
use std::{
    collections::{HashMap, hash_map::Entry},
    net::SocketAddr,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::time::Instant;
use zeroize::Zeroizing;

pub(crate) const COOKIE_EPOCH: Duration = Duration::from_secs(5);
const MAX_SESSIONS: usize = 4096;
const MAX_SESSIONS_PER_PEER: usize = 8;

fn target_hint(app: &AppId, server: &PublicKey) -> [u8; 16] {
    let digest = hash(&[b"ADP-target", &[wire::VERSION], app, server.id()]);
    *digest.first_chunk().unwrap()
}

fn reference_keys(sb: &[u8]) -> (Secret, Secret) {
    (mac(sb, b"reference", &[]), mac(sb, b"reference-nonce", &[]))
}

fn challenge_key(sb: &[u8], init: &[u8]) -> Secret {
    mac(sb, b"challenge", &[&hash(&[init])])
}

// KMAC takes the two 32-byte secrets as one key in the specified order.
fn derive(label: &[u8], left: &[u8], right: &[u8], transcript: &[u8; 32]) -> Secret {
    let mut input = Zeroizing::new([0; 64]);
    input[..32].copy_from_slice(left);
    input[32..].copy_from_slice(right);
    mac(&*input, label, &[transcript])
}

struct Parties<'a> {
    app: &'a AppId,
    a: &'a PublicKey,
    b: &'a PublicKey,
}

impl Parties<'_> {
    // fields = ct_A || Observed_Addr
    fn auth_key(&self, sa: &[u8], sb: &[u8], init: &[u8], fields: &[u8], nc: &[u8; 24]) -> Secret {
        let t = hash(&[init, fields, nc, self.app, self.a.id(), self.b.id()]);
        derive(b"auth", sa, sb, &t)
    }

    fn client_mac(&self, k: &Secret, header: &[u8]) -> Secret {
        mac(
            k.as_ref(),
            b"client",
            &[header, self.app, self.a.id(), self.b.id()],
        )
    }
}

struct Keys {
    sid: SessionId,
    a2b: Secret,
    b2a: Secret,
    server_mac: Secret,
}

impl Keys {
    fn new(k: &Secret, ss_e: &[u8], auth: &[u8], ack_header: &[u8]) -> Self {
        let t_final = hash(&[auth, ack_header]);
        let master = derive(b"master", k.as_ref(), ss_e, &t_final);
        let expand = |label: &[u8]| mac(master.as_ref(), label, &[]);
        let sid = *expand(b"sid").first_chunk().unwrap();
        Self {
            sid,
            a2b: expand(b"a2b"),
            b2a: expand(b"b2a"),
            server_mac: mac(master.as_ref(), b"server", &[&t_final, &sid]),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Initiator<'a> {
    identity: &'a Identity,
    server: &'a PublicKey,
    app: AppId,
    hint: [u8; 16],
}

pub(crate) struct Attempt<'a> {
    initiator: Initiator<'a>,
    sb: Zeroizing<ml_kem::SharedKey>,
    pub init: Vec<u8>,
}

impl<'a> Initiator<'a> {
    pub fn new(identity: &'a Identity, server: &'a PublicKey, app: AppId) -> Self {
        Self {
            identity,
            server,
            app,
            hint: target_hint(&app, server),
        }
    }

    pub fn start(self) -> Attempt<'a> {
        let (ct, sb) = self.server.key.encapsulate();
        let sb = Zeroizing::new(sb);
        let mut init = wire::packet(INIT, &[&self.hint, &random::<16>(), &ct, &[0; 78]]);
        let (key, nonce) = reference_keys(&sb);
        init.extend(seal_with_nonce(
            &key,
            nonce.first_chunk().unwrap(),
            &init,
            self.identity.public.identity_ref(),
        ));
        Attempt {
            initiator: self,
            sb,
            init,
        }
    }
}

impl Attempt<'_> {
    pub fn answer(&self, challenge: Packet<'_>) -> Option<Pending> {
        let Packet::Challenge {
            cookie,
            header,
            encrypted,
        } = challenge
        else {
            return None;
        };
        let nc = cookie.first_chunk()?;
        let key = challenge_key(&self.sb, &self.init);
        let fields = open_with_nonce(&key, nc, header, encrypted)?;
        let (ct, observed) = fields.split_first_chunk::<1088>()?;
        let i = self.initiator;
        let peers = Parties {
            app: &i.app,
            a: &i.identity.public,
            b: i.server,
        };
        let sa = Zeroizing::new(i.identity.key.decapsulate(ct.into()));
        let k = peers.auth_key(&sa, &self.sb, &self.init, &fields, nc);
        let ephemeral = DecapsulationKey512::generate();
        let mut auth = wire::packet(AUTH, &[cookie, &ephemeral.encapsulation_key().to_bytes()]);
        auth.extend_from_slice(peers.client_mac(&k, &auth).as_ref());
        Some(Pending {
            auth,
            ephemeral,
            observed: wire::decode_address(observed.try_into().ok()?),
            server: i.server.id,
            k,
        })
    }
}

// Retain the decapsulation key across invalid ACKs and exact AUTH retries.
pub(crate) struct Pending {
    ephemeral: DecapsulationKey512,
    k: Secret,
    server: [u8; 32],
    observed: SocketAddr,
    pub auth: Vec<u8>,
}

pub(crate) struct Established {
    pub session: Session,
    pub observed: SocketAddr,
    pub token: [u8; 16],
}

impl Pending {
    pub fn finish(&self, ack: Packet<'_>, addr: SocketAddr, now: Instant) -> Option<Established> {
        let Packet::Ack {
            header,
            prefix,
            ct,
            token,
            proof,
        } = ack
        else {
            return None;
        };
        if prefix != &self.auth[2..18] {
            return None;
        }
        let ss_e = Zeroizing::new(self.ephemeral.decapsulate(ct.into()));
        let keys = Keys::new(&self.k, &ss_e, &self.auth, header);
        if !bool::from(keys.server_mac.ct_eq(proof)) {
            return None;
        }
        Some(Established {
            session: Session::new(keys.sid, self.server, addr, keys.a2b, keys.b2a, now),
            observed: self.observed,
            token: *token,
        })
    }
}

// The reply cache and the key that validates its cookies expire together.
struct Epoch {
    key: Secret,
    replies: HashMap<Cookie, CachedReply>,
}

impl Epoch {
    fn new() -> Self {
        Self {
            key: Secret::new(random()),
            replies: HashMap::new(),
        }
    }

    fn guard_aad(&self, aad: &[u8]) -> Vec<u8> {
        [aad, &hash(&[self.key.as_ref()])].concat()
    }

    fn seal_cookie(
        &self,
        guard: &Secret,
        nc: &[u8; 24],
        aad: &[u8],
        reference: &[u8; 16],
        k: &Secret,
    ) -> Vec<u8> {
        let mut state = Zeroizing::new([0; 48]);
        state[..16].copy_from_slice(reference);
        state[16..].copy_from_slice(k.as_ref());
        let inner = seal_with_nonce(guard, nc, &self.guard_aad(aad), &*state);
        seal_with_nonce(&self.key, nc, aad, &inner)
    }

    fn open_cookie(
        &self,
        guard: &Secret,
        aad: &[u8],
        cookie: &Cookie,
    ) -> Option<([u8; 16], Secret)> {
        let (nc, outer) = cookie.split_first_chunk::<24>()?;
        let inner = open_with_nonce(&self.key, nc, aad, outer)?;
        let state = Zeroizing::new(open_with_nonce(guard, nc, &self.guard_aad(aad), &inner)?);
        let (reference, key) = state.split_first_chunk()?;
        Some((*reference, Secret::new(key.try_into().ok()?)))
    }
}

struct CachedReply {
    sid: SessionId,
    auth: Vec<u8>,
    ack: Vec<u8>,
}

pub(crate) struct Responder {
    identity: Identity,
    app: AppId,
    hint: [u8; 16],
    peers: HashMap<[u8; 16], Option<PublicKey>>,
    guard: Secret,
    origin: Instant,
    epoch: u64,
    current: Epoch,
    previous: Option<Epoch>,
    pub sessions: HashMap<SessionId, Session>,
}

impl Responder {
    pub fn new(
        identity: Identity,
        app: AppId,
        peers: impl IntoIterator<Item = PublicKey>,
        now: Instant,
    ) -> Self {
        let mut directory = HashMap::new();
        for key in peers {
            directory
                .entry(*key.identity_ref())
                .and_modify(|candidate| *candidate = None)
                .or_insert(Some(key));
        }
        Self {
            hint: target_hint(&app, identity.public_key()),
            identity,
            app,
            peers: directory,
            guard: Secret::new(random()),
            origin: now,
            epoch: 0,
            current: Epoch::new(),
            previous: None,
            sessions: HashMap::new(),
        }
    }

    pub fn rotate(&mut self, now: Instant) {
        let epoch = (now - self.origin).as_secs() / COOKIE_EPOCH.as_secs();
        if epoch != self.epoch {
            let old = std::mem::replace(&mut self.current, Epoch::new());
            self.previous = (epoch == self.epoch + 1).then_some(old);
            self.epoch = epoch;
        }
    }

    fn cookie_aad(&self, addr: SocketAddr) -> Vec<u8> {
        [
            self.app.as_slice(),
            self.identity.public.id(),
            &wire::address(addr),
        ]
        .concat()
    }

    pub fn challenge(
        &mut self,
        init: Packet<'_>,
        addr: SocketAddr,
        now: Instant,
    ) -> Option<Vec<u8>> {
        self.rotate(now);
        let Packet::Init {
            bytes,
            hint,
            ct,
            encrypted_ref,
        } = init
        else {
            return None;
        };
        if hint != &self.hint {
            return None;
        }
        let sb = Zeroizing::new(self.identity.key.decapsulate(ct.into()));
        let (key, nonce) = reference_keys(&sb);
        let reference = Zeroizing::new(open_with_nonce(
            &key,
            nonce.first_chunk()?,
            &bytes[..REF_AAD_LEN],
            encrypted_ref,
        )?);
        let a = self.peers.get(reference.as_slice())?.as_ref()?;
        let peers = Parties {
            app: &self.app,
            a,
            b: &self.identity.public,
        };
        let (ct_a, sa) = a.key.encapsulate();
        let sa = Zeroizing::new(sa);
        let nc = random::<24>();
        let fields = [ct_a.as_slice(), &wire::address(addr)].concat();
        let k = peers.auth_key(&sa, &sb, bytes, &fields, &nc);
        let outer = self.current.seal_cookie(
            &self.guard,
            &nc,
            &self.cookie_aad(addr),
            a.identity_ref(),
            &k,
        );
        let mut reply = wire::packet(CHALLENGE, &[&nc, &outer]);
        reply.extend(seal_with_nonce(
            &challenge_key(&sb, bytes),
            &nc,
            &reply,
            &fields,
        ));
        Some(reply)
    }

    pub fn acknowledge(
        &mut self,
        auth: Packet<'_>,
        addr: SocketAddr,
        now: Instant,
    ) -> Option<&[u8]> {
        self.rotate(now);
        let Packet::Auth {
            bytes,
            cookie,
            epk,
            proof,
        } = auth
        else {
            return None;
        };
        let aad = self.cookie_aad(addr);
        let (epoch, (reference, k)) = std::iter::once(&mut self.current)
            .chain(&mut self.previous)
            .find_map(|epoch| {
                let state = epoch.open_cookie(&self.guard, &aad, cookie)?;
                Some((epoch, state))
            })?;
        let a = self.peers.get(&reference)?.as_ref()?;
        let peers = Parties {
            app: &self.app,
            a,
            b: &self.identity.public,
        };
        let header = &bytes[..bytes.len() - proof.len()];
        if !bool::from(peers.client_mac(&k, header).ct_eq(proof)) {
            return None;
        }
        let ephemeral = EncapsulationKey512::new_from_slice(epk).ok()?;

        // Authenticate before consulting the reply cache or charging a quota.
        let slot = match epoch.replies.entry(*cookie) {
            Entry::Occupied(entry) => {
                let cached = entry.into_mut();
                let session = self.sessions.get(&cached.sid)?;
                return (bytes == cached.auth && !session.expired(now)).then_some(&cached.ack);
            }
            Entry::Vacant(slot) => slot,
        };
        if self.sessions.len() >= MAX_SESSIONS
            || self
                .sessions
                .values()
                .filter(|s| s.peer_id() == a.id())
                .count()
                >= MAX_SESSIONS_PER_PEER
        {
            return None;
        }
        let (ct_e, ss_e) = ephemeral.encapsulate();
        let ss_e = Zeroizing::new(ss_e);
        let token = random::<16>();
        let mut ack = wire::packet(ACK, &[&cookie[..16], &ct_e, &token]);
        let keys = Keys::new(&k, &ss_e, bytes, &ack);
        drop(ss_e);
        ack.extend_from_slice(keys.server_mac.as_ref());
        let sid = keys.sid;
        let Entry::Vacant(entry) = self.sessions.entry(sid) else {
            return None;
        };
        let mut session = Session::new(sid, a.id, addr, keys.b2a, keys.a2b, now);
        session.await_confirmation(token);
        entry.insert(session);
        let cached = slot.insert(CachedReply {
            sid,
            auth: bytes.to_vec(),
            ack,
        });
        Some(&cached.ack)
    }

    #[cfg(test)]
    pub fn state_counts(&self) -> (usize, usize, usize) {
        let active = self.sessions.values().filter(|s| s.confirmed()).count();
        let replies =
            self.current.replies.len() + self.previous.as_ref().map_or(0, |p| p.replies.len());
        (self.sessions.len() - active, active, replies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_ephemeral_key_must_be_valid_and_cannot_change_on_retry() {
        let now = Instant::now();
        let addr = "[::1]:8000".parse().unwrap();
        let a = Identity::from_seed(&[1; 64]);
        let b = Identity::from_seed(&[2; 64]);
        let pin = b.public_key().clone();
        let app = *b"com.acme.echo/v1";
        let mut b = Responder::new(b, app, [a.public_key().clone()], now);
        let attempt = Initiator::new(&a, &pin, app).start();
        let challenge = b
            .challenge(Packet::parse(&attempt.init).unwrap(), addr, now)
            .unwrap();
        let first = attempt.answer(Packet::parse(&challenge).unwrap()).unwrap();
        let mut invalid = first.auth[..906].to_vec();
        // A noncanonical first coefficient must fail even with a valid MAC.
        invalid[106..108].fill(0xff);
        let peers = Parties {
            a: a.public_key(),
            b: &pin,
            app: &app,
        };
        invalid.extend_from_slice(peers.client_mac(&first.k, &invalid).as_ref());
        assert!(
            b.acknowledge(Packet::parse(&invalid).unwrap(), addr, now)
                .is_none()
        );
        assert_eq!(b.state_counts(), (0, 0, 0));

        let auth = || Packet::parse(&first.auth).unwrap();
        let ack = b.acknowledge(auth(), addr, now).unwrap().to_vec();
        let conflict = attempt.answer(Packet::parse(&challenge).unwrap()).unwrap();
        assert_ne!(&first.auth[106..906], &conflict.auth[106..906]);
        assert!(
            b.acknowledge(Packet::parse(&conflict.auth).unwrap(), addr, now)
                .is_none()
        );
        assert_eq!(b.acknowledge(auth(), addr, now).unwrap(), ack);
        assert_eq!(b.state_counts(), (1, 0, 1));
    }

    #[test]
    fn inner_seal_rejects_rebinding_across_addresses_and_epochs() {
        let now = Instant::now();
        let addr: SocketAddr = "[2001:db8::1]:8000".parse().unwrap();
        let other: SocketAddr = "[2001:db8::2]:8000".parse().unwrap();
        let a = Identity::from_seed(&[1; 64]);
        let b = Identity::from_seed(&[2; 64]);
        let pin = b.public_key().clone();
        let app = *b"com.acme.echo/v1";
        let mut b = Responder::new(b, app, [a.public_key().clone()], now);
        let attempt = Initiator::new(&a, &pin, app).start();
        let challenge = b
            .challenge(Packet::parse(&attempt.init).unwrap(), addr, now)
            .unwrap();
        let original = attempt.answer(Packet::parse(&challenge).unwrap()).unwrap();
        let nc = original.auth[2..26].try_into().unwrap();
        let aad = [app.as_slice(), pin.id(), &wire::address(addr)].concat();
        let inner = open_with_nonce(&b.current.key, nc, &aad, &original.auth[26..106]).unwrap();
        let guard_aad = [aad.as_slice(), &hash(&[b.current.key.as_ref()])].concat();
        let state = open_with_nonce(&b.guard, nc, &guard_aad, &inner).unwrap();
        assert_eq!(&state[..16], a.public_key().identity_ref());
        assert_eq!(&state[16..], original.k.as_ref());

        // Even a registered client that can recompute its MAC and knows
        // the outer keys cannot move an existing inner seal.
        for (src, when) in [(other, now), (addr, now + COOKIE_EPOCH)] {
            b.rotate(when);
            let outer = seal_with_nonce(&b.current.key, nc, &b.cookie_aad(src), &inner);
            let mut auth = wire::packet(AUTH, &[nc, &outer, &original.auth[106..906]]);
            let peers = Parties {
                a: a.public_key(),
                b: &pin,
                app: &app,
            };
            let proof = peers.client_mac(&original.k, &auth);
            auth.extend_from_slice(proof.as_ref());
            assert!(
                b.acknowledge(Packet::parse(&auth).unwrap(), src, when)
                    .is_none()
            );
        }
        assert_eq!(b.state_counts(), (0, 0, 0));
        assert!(
            b.acknowledge(
                Packet::parse(&original.auth).unwrap(),
                addr,
                now + COOKIE_EPOCH
            )
            .is_some()
        );
    }
}
