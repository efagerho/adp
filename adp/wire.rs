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
pub(crate) type Cookie = [u8; 104];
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
    Init {
        app: &'a AppId,
        hint: &'a [u8; 14],
        nonce: &'a [u8; 16],
        pk: &'a [u8; 1184],
    },
    Challenge {
        nonce: &'a [u8; 16],
        cookie: &'a Cookie,
        ct: &'a Ciphertext,
    },
    Auth {
        cookie: &'a Cookie,
        ct: &'a Ciphertext,
        mac: &'a [u8; 32],
    },
    Ack {
        prefix: &'a [u8; 16],
        observed: &'a [u8; 18],
        mac: &'a [u8; 32],
    },
    Record(Record<'a>),
}

pub(crate) struct Record<'a> {
    pub kind: u8,
    pub sid: &'a SessionId,
    pub header: &'a [u8],
    pub sealed: &'a [u8],
}

fn take<'a, const N: usize>(input: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (field, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(field)
}

impl<'a> Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&[VERSION, kind], mut body) = bytes.split_first_chunk::<2>()? else {
            return None;
        };
        Some(match (kind, bytes.len()) {
            (INIT, 1232) => Self::Init {
                app: take(&mut body)?,
                hint: take(&mut body)?,
                nonce: take(&mut body)?,
                pk: take(&mut body)?,
            },
            (CHALLENGE, 1210) => Self::Challenge {
                nonce: take(&mut body)?,
                cookie: take(&mut body)?,
                ct: take(&mut body)?,
            },
            (AUTH, 1226) => Self::Auth {
                cookie: take(&mut body)?,
                ct: take(&mut body)?,
                mac: take(&mut body)?,
            },
            (ACK, 68) => Self::Ack {
                prefix: take(&mut body)?,
                observed: take(&mut body)?,
                mac: take(&mut body)?,
            },
            (DATA, 58..) | (PING | PONG, 74) => Self::Record(Record {
                kind,
                sid: take(&mut body)?,
                header: &bytes[..18],
                sealed: body,
            }),
            _ => return None,
        })
    }
}
