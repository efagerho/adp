use crate::{
    crypto::{Secret, open, random, seal},
    wire::{self, DATA, PING, PONG, Record, SessionId},
};
use std::{net::SocketAddr, time::Duration};
use tokio::time::Instant;

const PERIOD: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(15);

/// One authenticated peer on one verified UDP endpoint.
pub struct Session {
    id: SessionId,
    peer_id: [u8; 32],
    peer: SocketAddr,
    tx: Secret,
    rx: Secret,
    next_ping: Instant,
    probe: Option<Probe>,
}

struct Probe {
    token: [u8; 16],
    retry_at: Option<Instant>,
    retire_on_timeout: bool,
}

pub(crate) enum Incoming {
    Data(Vec<u8>),
    Reply(Vec<u8>),
}

pub(crate) enum Timer {
    Wait,
    Send(Vec<u8>),
    Retire,
}

impl Session {
    pub(crate) fn new(
        id: SessionId,
        peer_id: [u8; 32],
        peer: SocketAddr,
        tx: Secret,
        rx: Secret,
        first_ping: Instant,
    ) -> Self {
        Self {
            id,
            peer_id,
            peer,
            tx,
            rx,
            next_ping: first_ping,
            probe: None,
        }
    }

    pub fn id(&self) -> SessionId {
        self.id
    }
    pub fn peer_id(&self) -> &[u8; 32] {
        &self.peer_id
    }
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    pub(crate) fn data(&self, bytes: &[u8]) -> Vec<u8> {
        self.record(DATA, bytes)
    }

    fn record(&self, kind: u8, plaintext: &[u8]) -> Vec<u8> {
        let mut header = wire::packet(kind, &[&self.id]);
        let sealed = seal(&self.tx, &header, plaintext);
        header.extend(sealed);
        header
    }

    pub(crate) fn expired(&self, now: Instant) -> bool {
        now >= self.next_ping && self.probe.as_ref().is_some_and(|p| p.retire_on_timeout)
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.probe
            .as_ref()
            .and_then(|p| p.retry_at)
            .unwrap_or(self.next_ping)
    }

    pub(crate) fn receive(
        &mut self,
        from: SocketAddr,
        record: Record<'_>,
        now: Instant,
    ) -> Option<Incoming> {
        if self.expired(now)
            || record.sid != &self.id
            || wire::address(from) != wire::address(self.peer)
        {
            return None;
        }
        let plaintext = open(&self.rx, record.header, record.sealed)?;
        match record.kind {
            DATA => Some(Incoming::Data(plaintext)),
            PING => Some(Incoming::Reply(self.record(PONG, &plaintext))),
            PONG => {
                if now < self.next_ping && self.probe.as_ref().is_some_and(|p| plaintext == p.token)
                {
                    self.probe = None;
                }
                None
            }
            _ => unreachable!("record types checked by parser"),
        }
    }

    pub(crate) fn start_ack_probe(&mut self, now: Instant) -> Vec<u8> {
        self.start_probe(now, true)
    }

    fn start_probe(&mut self, now: Instant, retire_on_timeout: bool) -> Vec<u8> {
        let token = random();
        self.probe = Some(Probe {
            token,
            retry_at: Some(now + RETRY),
            retire_on_timeout,
        });
        self.next_ping = now + PERIOD;
        self.record(PING, &token)
    }

    pub(crate) fn tick(&mut self, now: Instant) -> Timer {
        if self.expired(now) {
            return Timer::Retire;
        }
        if now >= self.next_ping {
            // A probe still outstanding at the round boundary means one miss.
            let missed = self.probe.is_some();
            return Timer::Send(self.start_probe(now, missed));
        }
        if let Some(probe) = &mut self.probe
            && probe.retry_at.is_some_and(|retry| now >= retry)
        {
            probe.retry_at = None;
            let token = probe.token;
            return Timer::Send(self.record(PING, &token));
        }
        Timer::Wait
    }
}
