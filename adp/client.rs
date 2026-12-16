use crate::{
    crypto::{Identity, PublicKey, random},
    handshake::{COOKIE_EPOCH, Initiator, Pending},
    session::{Incoming, Session, Timer},
    wire::{AppId, Packet, SessionId},
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{self, Instant},
};

const SETUP: Duration = Duration::from_secs(30);
const INITIAL_RETRY: Duration = Duration::from_secs(1);

/// One established session. A background task answers probes even when the
/// application is idle. Dropping the handle shuts down the task and socket.
pub struct Client {
    sid: SessionId,
    observed: SocketAddr,
    outgoing: mpsc::Sender<SendRequest>,
    incoming: mpsc::Receiver<Vec<u8>>,
    driver: JoinHandle<io::Result<()>>,
}

struct SendRequest {
    bytes: Vec<u8>,
    result: oneshot::Sender<io::Result<()>>,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "ADP session closed")
}

impl Client {
    pub async fn connect(
        remote: SocketAddr,
        identity: &Identity,
        server: &PublicKey,
        app: AppId,
    ) -> io::Result<Self> {
        let local = if remote.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind(SocketAddr::new(local, 0)).await?;
        // The connected UDP socket filters all four flights and records by source.
        socket.connect(remote).await?;
        let mut buf = vec![0; 65535];
        let initiator = Initiator {
            identity,
            server,
            app,
        };
        let (session, observed) =
            time::timeout(SETUP, negotiate(&socket, &initiator, remote, &mut buf))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "ADP handshake timed out")
                })??;
        let sid = session.id();
        let (outgoing, requests) = mpsc::channel(16);
        let (delivery, incoming) = mpsc::channel(64);
        let driver = tokio::spawn(drive(socket, session, buf, requests, delivery));
        Ok(Self {
            sid,
            observed,
            outgoing,
            incoming,
            driver,
        })
    }

    pub fn session_id(&self) -> SessionId {
        self.sid
    }

    /// The initiator address authenticated in the responder's ACK.
    pub fn observed_addr(&self) -> SocketAddr {
        self.observed
    }

    pub async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        crate::wire::check_payload(bytes)?;
        let (result, completed) = oneshot::channel();
        self.outgoing
            .send(SendRequest {
                bytes: bytes.to_vec(),
                result,
            })
            .await
            .map_err(|_| closed())?;
        completed.await.map_err(|_| closed())?
    }

    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.incoming.recv().await.ok_or_else(closed)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

async fn negotiate(
    socket: &UdpSocket,
    initiator: &Initiator<'_>,
    remote: SocketAddr,
    buf: &mut [u8],
) -> io::Result<(Session, SocketAddr)> {
    let mut wait = INITIAL_RETRY;
    loop {
        let nonce = random();
        // The cookie can be as old as the time elapsed since this INIT.
        let auth_deadline = Instant::now() + COOKIE_EPOCH;
        socket.send(&initiator.init(&nonce)).await?;
        let expires = Instant::now() + wait;
        while Instant::now() < expires {
            let Ok(size) = time::timeout_at(expires, socket.recv(buf)).await else {
                break;
            };
            let challenge = &buf[..size?];
            let Some(Packet::Challenge {
                nonce: echoed,
                cookie,
                ct,
            }) = Packet::parse(challenge)
            else {
                continue;
            };
            if echoed != &nonce {
                continue;
            }
            if Instant::now() >= auth_deadline {
                break;
            }
            let pending = initiator.answer(&nonce, cookie, ct);
            let challenge = challenge.to_vec();
            if let Some(observed) =
                confirm(socket, &pending, &challenge, auth_deadline, buf).await?
            {
                return Ok((
                    pending.finish(initiator.server.id, remote, Instant::now()),
                    observed,
                ));
            }
            break;
        }
        wait *= 2;
    }
}

async fn confirm(
    socket: &UdpSocket,
    pending: &Pending,
    challenge: &[u8],
    deadline: Instant,
    buf: &mut [u8],
) -> io::Result<Option<SocketAddr>> {
    let mut wait = INITIAL_RETRY;
    while Instant::now() < deadline {
        socket.send(&pending.auth).await?;
        let retry = deadline.min(Instant::now() + wait);
        while Instant::now() < retry {
            let Ok(size) = time::timeout_at(retry, socket.recv(buf)).await else {
                break;
            };
            let bytes = &buf[..size?];
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if bytes == challenge {
                socket.send(&pending.auth).await?;
            } else if let Some(Packet::Ack {
                prefix,
                observed,
                mac,
            }) = Packet::parse(bytes)
                && pending.verifies(prefix, observed, mac)
            {
                return Ok(Some(crate::wire::decode_address(observed)));
            }
        }
        wait *= 2;
    }
    Ok(None)
}

async fn drive(
    socket: UdpSocket,
    mut session: Session,
    mut buf: Vec<u8>,
    mut requests: mpsc::Receiver<SendRequest>,
    delivery: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    loop {
        let deadline = session.deadline();
        tokio::select! {
            _ = time::sleep_until(deadline) => match session.tick(Instant::now()) {
                Timer::Send(bytes) => { socket.send(&bytes).await?; }
                Timer::Retire => break,
                Timer::Wait => {}
            },
            request = requests.recv() => {
                let Some(request) = request else { break };
                if session.expired(Instant::now()) { break; }
                let result = socket.send(&session.data(&request.bytes)).await.map(|_| ());
                let _ = request.result.send(result);
            }
            result = socket.recv(&mut buf) => {
                let size = result?;
                let Some(Packet::Record(record)) = Packet::parse(&buf[..size]) else { continue };
                match session.receive(session.peer_addr(), record, Instant::now()) {
                    Some(Incoming::Data(data)) => { let _ = delivery.try_send(data); }
                    Some(Incoming::Reply(bytes)) => { socket.send(&bytes).await?; }
                    None => {}
                }
            }
        }
    }
    Ok(())
}
