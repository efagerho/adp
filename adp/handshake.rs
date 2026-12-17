use crate::{
    crypto::{
        Identity, PublicKey, Secret, hash, mac, open, open_with_nonce, random, seal,
        seal_with_nonce,
    },
    session::Session,
    wire::{
        self, ACK, ACK_AAD_LEN, AUTH, AppId, CHALLENGE, Ciphertext, Cookie, INIT, Packet,
        REF_AAD_LEN, SessionId,
    },
};
use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, Generate, KeyExport,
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

fn target_hint(app: &AppId, server: &PublicKey) -> [u8; 16] {
    let digest = hash(&[b"ADP-target", &[wire::VERSION], app, server.id()]);
    *digest.first_chunk().unwrap()
}

fn cookie_prefix(auth: &[u8]) -> &[u8] {
    &auth[2..18]
}

// Both roles derive k_E || T_E. B carries this state in the sealed cookie.
fn ephemeral(init: &[u8], ct_e: &[u8], ss_e: &[u8], b: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let t_e = hash(&[init, ct_e]);
    let k_e = mac(ss_e, b"ephemeral", &[&t_e, b]);
    let mut state = Zeroizing::new([0; 64]);
    state[..32].copy_from_slice(k_e.as_ref());
    state[32..].copy_from_slice(&t_e);
    state
}

fn derive(label: &[u8], key: &[u8], shared: &[u8], transcript: &[u8; 32]) -> Secret {
    let mut input = Zeroizing::new([0; 64]);
    input[..32].copy_from_slice(key);
    input[32..].copy_from_slice(shared);
    mac(&*input, label, &[transcript])
}

/// The transcript through the public portion of AUTH. Neither role needs
/// the initiator's identity to derive the reference and ACK keys.
struct Schedule {
    app: AppId,
    b: [u8; 32],
    t_b: [u8; 32],
    k_b: Secret,
}

impl Schedule {
    fn new(app: AppId, b: [u8; 32], state: &[u8], ss_b: &[u8], aad_r: &[u8]) -> Self {
        let (k_e, t_e) = state.split_at(32);
        let t_b = hash(&[t_e, &app, &b, aad_r]);
        let k_b = derive(b"responder", k_e, ss_b, &t_b);
        Self { app, b, t_b, k_b }
    }

    fn reference_keys(&self) -> (Secret, Secret) {
        (
            mac(self.k_b.as_ref(), b"reference", &[]),
            mac(self.k_b.as_ref(), b"reference-nonce", &[]),
        )
    }

    fn open_reference(&self, aad: &[u8], encrypted_ref: &[u8]) -> Option<[u8; 16]> {
        let (key, nonce) = self.reference_keys();
        let plain = Zeroizing::new(open_with_nonce(
            &key,
            nonce.first_chunk()?,
            aad,
            encrypted_ref,
        )?);
        plain.as_slice().try_into().ok()
    }

    fn ack_key(&self) -> Secret {
        mac(self.k_b.as_ref(), b"ack", &[])
    }

    // header = AAD_ACK || Nonce_ACK, fields = ct_A || Observed_Addr || Token.
    fn finish(&self, auth: &[u8], header: &[u8], fields: &[u8], a: &[u8; 32], ss_a: &[u8]) -> Keys {
        let t_a = hash(&[&self.t_b, auth, header, fields, &self.app, a, &self.b]);
        let master = derive(b"master", self.k_b.as_ref(), ss_a, &t_a);
        let expand = |label: &[u8]| mac(master.as_ref(), label, &[]);
        let sid = *expand(b"sid").first_chunk::<16>().unwrap();
        Keys {
            sid,
            a2b: expand(b"a2b"),
            b2a: expand(b"b2a"),
            server_mac: mac(master.as_ref(), b"sack", &[&t_a, &sid]),
        }
    }
}

struct Keys {
    sid: SessionId,
    a2b: Secret,
    b2a: Secret,
    server_mac: Secret,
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
    ephemeral: DecapsulationKey768,
    pub nonce: [u8; 16],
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
        let ephemeral = DecapsulationKey768::generate();
        let nonce = random();
        let init = wire::packet(
            INIT,
            &[
                &self.hint,
                &nonce,
                &ephemeral.encapsulation_key().to_bytes(),
            ],
        );
        Attempt {
            initiator: self,
            ephemeral,
            nonce,
            init,
        }
    }
}

impl<'a> Attempt<'a> {
    // Consume the ephemeral key once. Retries reuse the resulting AUTH bytes.
    pub fn answer(self, cookie: &Cookie, ct_e: &Ciphertext) -> Pending<'a> {
        let initiator = self.initiator;
        let b = initiator.server.id;
        let state = {
            let ss_e = Zeroizing::new(self.ephemeral.decapsulate(ct_e.into()));
            ephemeral(&self.init, ct_e, &ss_e, &b)
        };
        drop(self.ephemeral);
        let (ct_b, ss_b) = initiator.server.key.encapsulate();
        let ss_b = Zeroizing::new(ss_b);
        let mut auth = wire::packet(AUTH, &[cookie, &ct_b]);
        let schedule = Schedule::new(initiator.app, b, &*state, &ss_b, &auth);
        drop((state, ss_b));
        let (key, nonce) = schedule.reference_keys();
        let reference = initiator.identity.public.identity_ref();
        auth.extend(seal_with_nonce(
            &key,
            nonce.first_chunk().unwrap(),
            &auth,
            reference,
        ));
        Pending {
            identity: initiator.identity,
            schedule,
            auth,
        }
    }
}

pub(crate) struct Pending<'a> {
    identity: &'a Identity,
    schedule: Schedule,
    pub auth: Vec<u8>,
}

pub(crate) struct Established {
    pub session: Session,
    pub observed: SocketAddr,
    pub token: [u8; 16],
}

impl Pending<'_> {
    pub fn finish(&self, ack: Packet<'_>, addr: SocketAddr, now: Instant) -> Option<Established> {
        let Packet::Ack {
            prefix,
            header,
            ciphertext,
        } = ack
        else {
            return None;
        };
        if prefix != cookie_prefix(&self.auth) {
            return None;
        }
        let (aad, nonce) = header.split_at(ACK_AAD_LEN);
        let plain = Zeroizing::new(open_with_nonce(
            &self.schedule.ack_key(),
            nonce.try_into().ok()?,
            aad,
            ciphertext,
        )?);
        let (fields, tag) = plain.split_last_chunk::<32>()?;
        let (ct_a, rest) = fields.split_first_chunk::<1088>()?;
        let (observed, token) = rest.split_first_chunk::<18>()?;
        let ss_a = Zeroizing::new(self.identity.key.decapsulate(ct_a.into()));
        let k = self
            .schedule
            .finish(&self.auth, header, fields, &self.identity.public.id, &ss_a);
        if !bool::from(k.server_mac.ct_eq(tag)) {
            return None;
        }
        Some(Established {
            session: Session::new(k.sid, self.schedule.b, addr, k.a2b, k.b2a, now),
            observed: wire::decode_address(observed),
            token: token.try_into().ok()?,
        })
    }
}

// Expiring the sealing key also discards the replies for its cookies.
// A consumed cookie remains consumed even if its session is retired.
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
}

struct CachedReply {
    auth: Vec<u8>,
    sid: SessionId,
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
            // Multiple bindings for a reference make it unusable.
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
            bytes,
            hint,
            nonce,
            epk,
        } = init
        else {
            return None;
        };
        if hint != &self.hint {
            return None;
        }
        let b = &self.identity.public.id;
        let ephemeral_key = EncapsulationKey768::new_from_slice(epk).ok()?;
        let (ct_e, ss_e) = ephemeral_key.encapsulate();
        let ss_e = Zeroizing::new(ss_e);
        let state = ephemeral(bytes, &ct_e, &ss_e, b);
        drop(ss_e);
        let cookie = seal(&self.current.key, &self.cookie_aad(addr), &*state);
        Some(wire::packet(CHALLENGE, &[nonce, &cookie, &ct_e]))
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
            ct,
            encrypted_ref,
        } = auth
        else {
            return None;
        };
        let aad = self.cookie_aad(addr);
        let (epoch, state) = std::iter::once(&mut self.current)
            .chain(&mut self.previous)
            .find_map(|epoch| {
                let state = Zeroizing::new(open(&epoch.key, &aad, cookie)?);
                Some((epoch, state))
            })?;
        let slot = match epoch.replies.entry(*cookie) {
            Entry::Occupied(entry) => {
                let cached = entry.into_mut();
                let session = self.sessions.get(&cached.sid)?;
                return (bytes == cached.auth && !session.expired(now)).then_some(&cached.ack);
            }
            Entry::Vacant(slot) => slot,
        };
        if self.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        let aad_r = &bytes[..REF_AAD_LEN];
        let ss_b = Zeroizing::new(self.identity.key.decapsulate(ct.into()));
        let schedule = Schedule::new(self.app, self.identity.public.id, &state, &ss_b, aad_r);
        drop((state, ss_b));
        let reference = schedule.open_reference(aad_r, encrypted_ref)?;
        let peer = self.peers.get(&reference)?.as_ref()?;
        let (session, ack) = schedule.reply(bytes, peer, addr, now);
        let sid = session.id();
        let Entry::Vacant(entry) = self.sessions.entry(sid) else {
            return None;
        };
        entry.insert(session);
        let cached = slot.insert(CachedReply {
            auth: bytes.to_vec(),
            sid,
            ack,
        });
        Some(&cached.ack)
    }
}

impl Schedule {
    fn reply(
        &self,
        auth: &[u8],
        peer: &PublicKey,
        addr: SocketAddr,
        now: Instant,
    ) -> (Session, Vec<u8>) {
        let (ct_a, ss_a) = peer.key.encapsulate();
        let ss_a = Zeroizing::new(ss_a);
        let token = random::<16>();
        let nonce = random::<24>();
        let mut ack = wire::packet(ACK, &[cookie_prefix(auth), &nonce]);
        let mut plain = Zeroizing::new(Vec::with_capacity(ct_a.len() + 18 + 16 + 32));
        plain.extend_from_slice(&ct_a);
        plain.extend_from_slice(&wire::address(addr));
        plain.extend_from_slice(&token);
        let k = self.finish(auth, &ack, &plain, &peer.id, &ss_a);
        drop(ss_a);
        plain.extend_from_slice(k.server_mac.as_ref());
        ack.extend(seal_with_nonce(
            &self.ack_key(),
            &nonce,
            &ack[..ACK_AAD_LEN],
            &plain,
        ));
        let mut session = Session::new(k.sid, peer.id, addr, k.b2a, k.a2b, now);
        session.await_confirmation(token);
        (session, ack)
    }
}
