use crate::{
    crypto::Identity,
    handshake::Responder,
    session::{Incoming, Session, Timer},
    wire::{self, AppId, Packet, SessionId},
};
use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    net::SocketAddr,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{self, Instant, Interval, MissedTickBehavior},
};

const MAX_SESSIONS: usize = 4096;

/// Multiplexes independent sessions on one UDP socket. Poll `recv` in the
/// application loop to service handshakes, keep-alives and incoming data.
pub struct Server {
    socket: UdpSocket,
    responder: Responder,
    sessions: HashMap<SessionId, Session>,
    timer: Interval,
    buf: Vec<u8>,
}

impl Server {
    pub async fn bind(addr: SocketAddr, identity: Identity, app: AppId) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        let mut timer = time::interval(Duration::from_secs(1));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Ok(Self {
            socket,
            responder: Responder::new(identity, app, Instant::now()),
            sessions: HashMap::new(),
            timer,
            buf: vec![0; 65535],
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    pub fn session(&self, id: &SessionId) -> Option<&Session> {
        self.sessions.get(id)
    }

    pub async fn send(&self, id: &SessionId, data: &[u8]) -> io::Result<()> {
        wire::check_payload(data)?;
        let session = self
            .session(id)
            .filter(|s| !s.expired(Instant::now()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "unknown or expired ADP session",
                )
            })?;
        self.socket
            .send_to(&session.data(data), session.peer_addr())
            .await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> io::Result<(SessionId, Vec<u8>)> {
        loop {
            let (size, from) = tokio::select! {
                biased;
                _ = self.timer.tick() => { self.maintain().await; continue; }
                result = self.socket.recv_from(&mut self.buf) => result?,
            };
            let now = Instant::now();
            let Some(packet) = Packet::parse(&self.buf[..size]) else {
                continue;
            };
            match packet {
                Packet::Init { .. } => {
                    if let Some(reply) = self.responder.challenge(packet, from, now) {
                        let _ = self.socket.send_to(&reply, from).await;
                    }
                }
                Packet::Auth { .. } => {
                    let Some((session, ack)) = self.responder.accept(packet, from, now) else {
                        continue;
                    };
                    let full = self.sessions.len() >= MAX_SESSIONS;
                    let initial_ping = match self.sessions.entry(session.id()) {
                        Entry::Occupied(_) => None,
                        Entry::Vacant(_) if full => continue,
                        Entry::Vacant(slot) => Some(slot.insert(session).start_ack_probe(now)),
                    };
                    let _ = self.socket.send_to(&ack, from).await;
                    if let Some(ping) = initial_ping {
                        let _ = self.socket.send_to(&ping, from).await;
                    }
                }
                Packet::Record(record) => {
                    let Some(session) = self.sessions.get_mut(record.sid) else {
                        continue;
                    };
                    match session.receive(from, record, now) {
                        Some(Incoming::Data(data)) => return Ok((session.id(), data)),
                        Some(Incoming::Reply(pong)) => {
                            let _ = self.socket.send_to(&pong, from).await;
                        }
                        None => {}
                    }
                }
                _ => {}
            }
        }
    }

    async fn maintain(&mut self) {
        let now = Instant::now();
        self.responder.rotate(now);
        let mut probes = Vec::new();
        self.sessions.retain(|_, session| match session.tick(now) {
            Timer::Retire => false,
            Timer::Wait => true,
            Timer::Send(bytes) => {
                probes.push((session.peer_addr(), bytes));
                true
            }
        });
        for (addr, probe) in probes {
            let _ = self.socket.send_to(&probe, addr).await;
        }
    }
}
