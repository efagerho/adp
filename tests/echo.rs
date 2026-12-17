use adp::{Client, Identity, PublicKey, Server};
use std::{io, net::SocketAddr, time::Duration};
use tokio::time::timeout;

async fn echo_on(bind: SocketAddr) -> io::Result<()> {
    let app = *b"com.acme.echo/v1";
    let server_key = Identity::from_seed(&[1; 64]);
    let pin = PublicKey::from_bytes(&server_key.public_key().to_bytes())?;
    let first = Identity::from_seed(&[2; 64]);
    let second = Identity::from_seed(&[3; 64]);
    let peers = [first.public_key().clone(), second.public_key().clone()];
    let mut server = Server::bind(bind, server_key, app, peers).await?;
    let addr = server.local_addr()?;
    let echo = tokio::spawn(async move {
        for _ in 0..6 {
            let (sid, bytes) = server.recv().await?;
            server.send(&sid, &bytes).await?;
        }
        io::Result::Ok(server)
    });

    let (mut a, mut b) = tokio::try_join!(
        Client::connect(addr, &first, &pin, app),
        Client::connect_with_data(addr, &second, &pin, app, &[0, 255, 1, 0])
    )?;
    assert_ne!(a.session_id(), b.session_id());
    a.send(&[]).await?;
    assert_eq!(a.recv().await?, Vec::<u8>::new());
    assert_eq!(b.recv().await?, [0, 255, 1, 0]);
    for (x, y) in [(vec![17; 1174], vec![109; 1174]), (vec![9], vec![])] {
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

#[tokio::test]
async fn first_payload_boundaries() {
    timeout(Duration::from_secs(5), async {
        let app = *b"com.acme.echo/v1";
        let b = Identity::from_seed(&[1; 64]);
        let pin = b.public_key().clone();
        let a = Identity::from_seed(&[2; 64]);
        let mut server = Server::bind(
            "127.0.0.1:0".parse().unwrap(),
            b,
            app,
            [a.public_key().clone()],
        )
        .await
        .unwrap();
        let dest = server.local_addr().unwrap();
        for n in [0, 1, 1174, 1394, 1414] {
            let bytes = vec![42; n];
            let (client, received) = tokio::join!(
                Client::connect_with_data(dest, &a, &pin, app, &bytes),
                server.recv()
            );
            let client = client.unwrap();
            let (sid, data) = received.unwrap();
            assert_eq!(sid, client.session_id());
            assert_eq!(data, bytes);
            assert_eq!(server.session(&sid).unwrap().peer_id(), a.public_key().id());
        }
    })
    .await
    .unwrap();
}
