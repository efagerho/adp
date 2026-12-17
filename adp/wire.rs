use std::net::SocketAddr;

pub(crate) fn decode_address(bytes: &[u8; 18]) -> SocketAddr {
    let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16]).unwrap());
    SocketAddr::new(
        std::net::IpAddr::V6(ip).to_canonical(),
        u16::from_be_bytes([bytes[16], bytes[17]]),
    )
}

pub(crate) fn check_payload(bytes: &[u8]) -> std::io::Result<()> {
    // UDP's 16-bit length includes its 8-byte header. ADP adds 58 bytes.
    if bytes.len() > u16::MAX as usize - 8 - 58 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "payload exceeds UDP datagram size",
        ));
    }
    Ok(())
}

pub type AppId = [u8; 16];
pub type SessionId = [u8; 16];
pub(crate) type Cookie = [u8; 88];
pub(crate) type Ciphertext = [u8; 1088];

pub(crate) const VERSION: u8 = 1;
pub(crate) const INIT: u8 = 1;
pub(crate) const CHALLENGE: u8 = 2;
pub(crate) const AUTH: u8 = 3;
pub(crate) const ACK: u8 = 4;
pub(crate) const DATA: u8 = 5;
pub(crate) const PING: u8 = 6;
pub(crate) const PONG: u8 = 7;

pub(crate) fn address(addr: SocketAddr) -> [u8; 18] {
    let ip = match addr {
        SocketAddr::V4(v4) => v4.ip().to_ipv6_mapped(),
        SocketAddr::V6(v6) => *v6.ip(),
    };
    let mut bytes = [0; 18];
    bytes[..16].copy_from_slice(&ip.octets());
    bytes[16..].copy_from_slice(&addr.port().to_be_bytes());
    bytes
}

pub(crate) fn packet(kind: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + fields.iter().map(|f| f.len()).sum::<usize>());
    out.extend_from_slice(&[VERSION, kind]);
    for field in fields {
        out.extend_from_slice(field);
    }
    out
}

pub(crate) enum Packet<'a> {
    Init(Init<'a>),
    Challenge(Challenge<'a>),
    Auth(Auth<'a>),
    Ack(Ack<'a>),
    Record(Record<'a>),
}

pub(crate) struct Init<'a> {
    pub bytes: &'a [u8],
    pub header: &'a [u8],
    pub hint: &'a [u8; 16],
    pub ct: &'a Ciphertext,
    pub encrypted_ref: &'a [u8; 32],
}

pub(crate) struct Challenge<'a> {
    pub cookie: &'a Cookie,
    pub header: &'a [u8],
    pub encrypted: &'a [u8],
}

pub(crate) struct Auth<'a> {
    pub bytes: &'a [u8],
    pub header: &'a [u8],
    pub cookie: &'a Cookie,
    pub epk: &'a [u8; 800],
    pub proof: &'a [u8; 32],
}

pub(crate) struct Ack<'a> {
    pub header: &'a [u8],
    pub prefix: &'a [u8; 16],
    pub ct: &'a [u8; 768],
    pub proof: &'a [u8; 32],
}

pub(crate) struct Record<'a> {
    pub kind: u8,
    pub sid: &'a SessionId,
    pub header: &'a [u8],
    pub sealed: &'a [u8],
}

impl<'a> Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let &[VERSION, kind, ..] = bytes else {
            return None;
        };
        // Check the datagram length before slicing at the specified wire offsets.
        Some(match (kind, bytes.len()) {
            (INIT, 1232) if bytes[1122..1200] == [0; 78] => Self::Init(Init {
                bytes,
                header: &bytes[..1200],
                hint: bytes[2..18].try_into().ok()?,
                ct: bytes[34..1122].try_into().ok()?,
                encrypted_ref: bytes[1200..].try_into().ok()?,
            }),
            (CHALLENGE, 1212) => Self::Challenge(Challenge {
                cookie: bytes[2..90].try_into().ok()?,
                header: &bytes[..90],
                encrypted: &bytes[90..],
            }),
            (AUTH, 922) => Self::Auth(Auth {
                bytes,
                header: &bytes[..890],
                cookie: bytes[2..90].try_into().ok()?,
                epk: bytes[90..890].try_into().ok()?,
                proof: bytes[890..].try_into().ok()?,
            }),
            (ACK, 818) => Self::Ack(Ack {
                header: &bytes[..786],
                prefix: bytes[2..18].try_into().ok()?,
                ct: bytes[18..786].try_into().ok()?,
                proof: bytes[786..].try_into().ok()?,
            }),
            (DATA, 58..) | (PING | PONG, 74) => Self::Record(Record {
                kind,
                sid: bytes[2..18].try_into().ok()?,
                header: &bytes[..18],
                sealed: &bytes[18..],
            }),
            _ => return None,
        })
    }
}
