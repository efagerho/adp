use crate::{
    crypto::{
        Identity, PublicKey, Secret, hash, mac, open, open_with_nonce, random, seal_with_nonce,
    },
    session::Session,
    wire::{self, ACK, AUTH, AppId, CHALLENGE, Cookie, INIT, SessionId},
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

struct InitialKeys {
    reference: Secret,
    nonce: Secret<24>,
    challenge: Secret,
}

impl InitialKeys {
    fn new(sb: &[u8]) -> Self {
        let material = mac::<88>(sb, b"initial", &[]);
        Self {
            reference: Secret::new(material[..32].try_into().unwrap()),
            nonce: Secret::new(material[32..56].try_into().unwrap()),
            challenge: Secret::new(material[56..].try_into().unwrap()),
        }
    }
}

fn challenge_aad(header: &[u8], init: &[u8]) -> Vec<u8> {
    [header, init].concat()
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

impl<'a> Parties<'a> {
    fn new(app: &'a AppId, a: &'a PublicKey, b: &'a PublicKey) -> Self {
        Self { app, a, b }
    }

    // fields = ct_A || Observed_Addr
    fn auth_key(&self, sa: &[u8], sb: &[u8], init: &[u8], fields: &[u8], nc: &[u8; 24]) -> Secret {
        let t = hash(&[init, fields, nc, self.app, self.a.id(), self.b.id()]);
        derive(b"auth", sa, sb, &t)
    }

    fn client_proof(&self, k: Secret, header: &[u8]) -> AuthProof {
        let header_hash = hash(&[header]);
        let mac = mac(
            k.as_ref(),
            b"client",
            &[&header_hash, self.app, self.a.id(), self.b.id()],
        );
        AuthProof {
            k,
            header_hash,
            mac,
        }
    }
}

struct AuthProof {
    k: Secret,
    header_hash: [u8; 32],
    mac: Secret,
}

struct Keys {
    sid: SessionId,
    token: [u8; 16],
    a2b: Secret,
    b2a: Secret,
    server_mac: Secret,
}

impl AuthProof {
    fn session_keys(&self, ss_e: &[u8], ack_header: &[u8]) -> Keys {
        let t_final = hash(&[&self.header_hash, self.mac.as_ref(), ack_header]);
        let master = derive(b"master", self.k.as_ref(), ss_e, &t_final);
        let traffic = mac::<96>(master.as_ref(), b"traffic", &[]);
        let sid = traffic[64..80].try_into().unwrap();
        Keys {
            sid,
            token: traffic[80..].try_into().unwrap(),
            a2b: Secret::new(traffic[..32].try_into().unwrap()),
            b2a: Secret::new(traffic[32..64].try_into().unwrap()),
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
    challenge_key: Secret,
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
        let initial = InitialKeys::new(&sb);
        init.extend(seal_with_nonce(
            &initial.reference,
            &initial.nonce,
            &init,
            self.identity.public.identity_ref(),
        ));
        Attempt {
            initiator: self,
            sb,
            challenge_key: initial.challenge,
            init,
        }
    }
}

impl Attempt<'_> {
    pub fn answer(&self, challenge: wire::Challenge<'_>) -> Option<Pending> {
        let nc = challenge.cookie.first_chunk()?;
        let aad = challenge_aad(challenge.header, &self.init);
        let fields = open_with_nonce(&self.challenge_key, nc, &aad, challenge.encrypted)?;
        let (ct, observed) = fields.split_first_chunk::<1088>()?;
        let i = self.initiator;
        let peers = Parties::new(&i.app, &i.identity.public, i.server);
        let sa = Zeroizing::new(i.identity.key.decapsulate(ct.into()));
        let k = peers.auth_key(&sa, &self.sb, &self.init, &fields, nc);
        let ephemeral = DecapsulationKey512::generate();
        let mut auth = wire::packet(
            AUTH,
            &[challenge.cookie, &ephemeral.encapsulation_key().to_bytes()],
        );
        let proof = peers.client_proof(k, &auth);
        auth.extend_from_slice(proof.mac.as_ref());
        Some(Pending {
            auth,
            proof,
            ephemeral,
            observed: wire::decode_address(observed.try_into().ok()?),
            server: i.server.id,
        })
    }
}

// Retain the decapsulation key across invalid ACKs and exact AUTH retries.
pub(crate) struct Pending {
    ephemeral: DecapsulationKey512,
    proof: AuthProof,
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
    pub fn finish(
        &self,
        ack: wire::Ack<'_>,
        addr: SocketAddr,
        now: Instant,
    ) -> Option<Established> {
        if ack.prefix != &self.auth[2..18] {
            return None;
        }
        let ss_e = Zeroizing::new(self.ephemeral.decapsulate(ack.ct.into()));
        let keys = self.proof.session_keys(&ss_e, ack.header);
        if !bool::from(keys.server_mac.ct_eq(ack.proof)) {
            return None;
        }
        Some(Established {
            session: Session::new(keys.sid, self.server, addr, keys.a2b, keys.b2a, now),
            observed: self.observed,
            token: keys.token,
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

    fn seal_cookie(&self, nc: &[u8; 24], aad: &[u8], reference: &[u8; 16], k: &Secret) -> Vec<u8> {
        let mut state = Zeroizing::new([0; 48]);
        state[..16].copy_from_slice(reference);
        state[16..].copy_from_slice(k.as_ref());
        seal_with_nonce(&self.key, nc, aad, &*state)
    }

    fn open_cookie(&self, aad: &[u8], cookie: &Cookie) -> Option<([u8; 16], Secret)> {
        let state = Zeroizing::new(open(&self.key, aad, cookie)?);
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
        init: wire::Init<'_>,
        addr: SocketAddr,
        now: Instant,
    ) -> Option<Vec<u8>> {
        self.rotate(now);
        if init.hint != &self.hint {
            return None;
        }
        let sb = Zeroizing::new(self.identity.key.decapsulate(init.ct.into()));
        let initial = InitialKeys::new(&sb);
        let reference = Zeroizing::new(open_with_nonce(
            &initial.reference,
            &initial.nonce,
            init.header,
            init.encrypted_ref,
        )?);
        let a = self.peers.get(reference.as_slice())?.as_ref()?;
        let peers = Parties::new(&self.app, a, &self.identity.public);
        let (ct_a, sa) = a.key.encapsulate();
        let sa = Zeroizing::new(sa);
        let nc = random::<24>();
        let fields = [ct_a.as_slice(), &wire::address(addr)].concat();
        let k = peers.auth_key(&sa, &sb, init.bytes, &fields, &nc);
        let sealed = self
            .current
            .seal_cookie(&nc, &self.cookie_aad(addr), a.identity_ref(), &k);
        let mut reply = wire::packet(CHALLENGE, &[&nc, &sealed]);
        let aad = challenge_aad(&reply, init.bytes);
        reply.extend(seal_with_nonce(&initial.challenge, &nc, &aad, &fields));
        Some(reply)
    }

    pub fn acknowledge(
        &mut self,
        auth: wire::Auth<'_>,
        addr: SocketAddr,
        now: Instant,
    ) -> Option<&[u8]> {
        self.rotate(now);
        let aad = self.cookie_aad(addr);
        let (epoch, (reference, k)) = std::iter::once(&mut self.current)
            .chain(&mut self.previous)
            .find_map(|epoch| {
                let state = epoch.open_cookie(&aad, auth.cookie)?;
                Some((epoch, state))
            })?;
        let a = self.peers.get(&reference)?.as_ref()?;
        let peers = Parties::new(&self.app, a, &self.identity.public);
        let proof = peers.client_proof(k, auth.header);
        if !bool::from(proof.mac.ct_eq(auth.proof)) {
            return None;
        }
        let ephemeral = EncapsulationKey512::new_from_slice(auth.epk).ok()?;

        // Authenticate before consulting the reply cache or charging a quota.
        let slot = match epoch.replies.entry(*auth.cookie) {
            Entry::Occupied(entry) => {
                let cached = entry.into_mut();
                let session = self.sessions.get(&cached.sid)?;
                return (auth.bytes == cached.auth && !session.expired(now)).then_some(&cached.ack);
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
        let mut ack = wire::packet(ACK, &[&auth.cookie[..16], &ct_e]);
        let keys = proof.session_keys(&ss_e, &ack);
        drop(ss_e);
        ack.extend_from_slice(keys.server_mac.as_ref());
        let sid = keys.sid;
        let Entry::Vacant(entry) = self.sessions.entry(sid) else {
            return None;
        };
        let mut session = Session::new(sid, a.id, addr, keys.b2a, keys.a2b, now);
        session.await_confirmation(keys.token);
        entry.insert(session);
        let cached = slot.insert(CachedReply {
            sid,
            auth: auth.bytes.to_vec(),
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
    use crate::tests::{auth_packet, challenge_packet, init_packet};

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
        let challenge = b.challenge(init_packet(&attempt.init), addr, now).unwrap();
        let first = attempt.answer(challenge_packet(&challenge)).unwrap();
        let mut invalid = first.auth[..890].to_vec();
        // A noncanonical first coefficient must fail even with a valid MAC.
        invalid[90..92].fill(0xff);
        let peers = Parties {
            a: a.public_key(),
            b: &pin,
            app: &app,
        };
        let proof = peers.client_proof(first.proof.k.clone(), &invalid);
        invalid.extend_from_slice(proof.mac.as_ref());
        assert!(b.acknowledge(auth_packet(&invalid), addr, now).is_none());
        assert_eq!(b.state_counts(), (0, 0, 0));

        let auth = || auth_packet(&first.auth);
        let ack = b.acknowledge(auth(), addr, now).unwrap().to_vec();
        let conflict = attempt.answer(challenge_packet(&challenge)).unwrap();
        assert_ne!(auth().epk, auth_packet(&conflict.auth).epk);
        assert!(
            b.acknowledge(auth_packet(&conflict.auth), addr, now)
                .is_none()
        );
        assert_eq!(b.acknowledge(auth(), addr, now).unwrap(), ack);
        assert_eq!(b.state_counts(), (1, 0, 1));
    }

    #[test]
    fn cookie_matches_wire_equation_and_binds_context() {
        let now = Instant::now();
        let addr: SocketAddr = "[2001:db8::1]:8000".parse().unwrap();
        let a = Identity::from_seed(&[1; 64]);
        let b = Identity::from_seed(&[2; 64]);
        let pin = b.public_key().clone();
        let app = *b"com.acme.echo/v1";
        let mut b = Responder::new(b, app, [a.public_key().clone()], now);
        let attempt = Initiator::new(&a, &pin, app).start();
        let challenge = b.challenge(init_packet(&attempt.init), addr, now).unwrap();
        let original = attempt.answer(challenge_packet(&challenge)).unwrap();
        let cookie = auth_packet(&original.auth).cookie;
        let nc = cookie[..24].try_into().unwrap();
        let aad = [app.as_slice(), pin.id(), &wire::address(addr)].concat();
        let state = open_with_nonce(&b.current.key, nc, &aad, &cookie[24..]).unwrap();
        assert_eq!(&state[..16], a.public_key().identity_ref());
        assert_eq!(&state[16..], original.proof.k.as_ref());

        // Change the application, responder, source IP or port independently.
        for offset in [0, 16, 48, 64] {
            let mut changed = aad.clone();
            changed[offset] ^= 1;
            assert!(b.current.open_cookie(&changed, cookie).is_none());
        }
        b.rotate(now + COOKIE_EPOCH);
        assert!(b.current.open_cookie(&aad, cookie).is_none());
        assert!(b.previous.unwrap().open_cookie(&aad, cookie).is_some());
    }
}
