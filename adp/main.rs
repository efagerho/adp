use adp::{AppId, Client, Identity, PublicKey, Server};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    env,
    error::Error,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    time::Duration,
};
use zeroize::Zeroizing;

const ECHO: AppId = *b"com.acme.echo/v1";
const USAGE: &str = "usage:
  adp keygen <private.seed>
  adp server <bind-ip:port> <server.seed>
  adp client <server-ip:port> <client.seed> <server.pub>";

fn keygen(path: &str) -> Result<(), Box<dyn Error>> {
    let mut seed = Zeroizing::new([0u8; 64]);
    getrandom::fill(seed.as_mut()).map_err(io::Error::other)?;
    let public = Identity::from_seed(&seed).public_key().to_bytes();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(seed.as_ref())?;
    writeln!(io::stdout().lock(), "{}", STANDARD.encode(public))?;
    Ok(())
}

fn identity(path: &str) -> io::Result<Identity> {
    let seed = Zeroizing::new(fs::read(path)?);
    Ok(Identity::from_seed(seed.as_slice().try_into().map_err(
        |_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a 64-byte private seed",
            )
        },
    )?))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, seed] if cmd == "keygen" => keygen(seed)?,
        [cmd, addr, seed] if cmd == "server" => {
            let mut server = Server::bind(addr.parse()?, identity(seed)?, ECHO).await?;
            eprintln!("ADP echo server listening on {}", server.local_addr()?);
            loop {
                let (sid, payload) = server.recv().await?;
                if let Err(error) = server.send(&sid, &payload).await {
                    eprintln!("echo send failed: {error}");
                }
            }
        }
        [cmd, addr, seed, pin] if cmd == "client" => {
            let server = PublicKey::from_bytes(&STANDARD.decode(fs::read_to_string(pin)?.trim())?)?;
            let mut payload = Vec::new();
            io::stdin().lock().take(65536).read_to_end(&mut payload)?;
            let mut client =
                Client::connect(addr.parse()?, &identity(seed)?, &server, ECHO).await?;
            client.send(&payload).await?;
            let echo = tokio::time::timeout(Duration::from_secs(5), client.recv())
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "no echo within five seconds")
                })??;
            io::stdout().lock().write_all(&echo)?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
