use adp::{Client, Identity, PublicKey, Server};
use std::{io, net::SocketAddr, time::Duration};
use tokio::time::timeout;

async fn echo_on(bind: SocketAddr) -> io::Result<()> {
    let app = *b"com.acme.echo/v1";
    let server_key = Identity::from_seed(&[1; 64]);
    let pin = PublicKey::from_bytes(&server_key.public_key().to_bytes())?;
    let mut server = Server::bind(bind, server_key, app).await?;
    let addr = server.local_addr()?;
    let echo = tokio::spawn(async move {
        for _ in 0..6 {
            let (sid, bytes) = server.recv().await?;
            server.send(&sid, &bytes).await?;
        }
        io::Result::Ok(server)
    });

    let first = Identity::from_seed(&[2; 64]);
    let second = Identity::from_seed(&[3; 64]);
    let (mut a, mut b) = tokio::try_join!(
        Client::connect(addr, &first, &pin, app),
        Client::connect(addr, &second, &pin, app)
    )?;
    assert_ne!(a.session_id(), b.session_id());
    for (x, y) in [
        (vec![], vec![0, 255, 1, 0]),
        (vec![17; 1174], vec![109; 1174]),
        (vec![9], vec![]),
    ] {
        tokio::try_join!(a.send(&x), b.send(&y))?;
        let (ax, by) = tokio::try_join!(a.recv(), b.recv())?;
        assert_eq!((ax, by), (x, y));
    }
    let server = echo.await??;
    let session_a = server.session(&a.session_id()).unwrap();
    let session_b = server.session(&b.session_id()).unwrap();
    assert_eq!(session_a.peer_id(), first.public_key().id());
    assert_eq!(session_b.peer_id(), second.public_key().id());
    assert_eq!(session_a.peer_addr(), a.observed_addr());
    assert_eq!(session_b.peer_addr(), b.observed_addr());
    Ok(())
}

#[tokio::test]
async fn multiple_clients_on_ipv4() {
    timeout(
        Duration::from_secs(8),
        echo_on("127.0.0.1:0".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn multiple_clients_on_ipv6() {
    timeout(Duration::from_secs(8), echo_on("[::1]:0".parse().unwrap()))
        .await
        .unwrap()
        .unwrap();
}
