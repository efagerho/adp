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
pub(crate) const REF_AAD_LEN: usize = 2 + 16 + 16 + 1088 + 78;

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
    pub cookie: &'a Cookie,
    pub epk: &'a [u8; 800],
    pub proof: &'a [u8; 32],
}

pub(crate) struct Ack<'a> {
    pub header: &'a [u8],
    pub prefix: &'a [u8; 16],
    pub ct: &'a [u8; 768],
    pub token: &'a [u8; 16],
    pub proof: &'a [u8; 32],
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
            (INIT, 1232) => {
                let hint = take(&mut body)?;
                let _nonce = take::<16>(&mut body)?;
                let ct = take(&mut body)?;
                if take::<78>(&mut body)? != &[0; 78] {
                    return None;
                }
                Self::Init(Init {
                    bytes,
                    hint,
                    ct,
                    encrypted_ref: take(&mut body)?,
                })
            }
            (CHALLENGE, 1228) => Self::Challenge(Challenge {
                cookie: take(&mut body)?,
                header: &bytes[..106],
                encrypted: body,
            }),
            (AUTH, 938) => Self::Auth(Auth {
                bytes,
                cookie: take(&mut body)?,
                epk: take(&mut body)?,
                proof: take(&mut body)?,
            }),
            (ACK, 834) => Self::Ack(Ack {
                header: &bytes[..802],
                prefix: take(&mut body)?,
                ct: take(&mut body)?,
                token: take(&mut body)?,
                proof: take(&mut body)?,
            }),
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
