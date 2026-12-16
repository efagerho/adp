# ADP echo

A Rust implementation of [ADP version 1](src/specification.md). One Tokio server handles multiple sessions on a single UDP socket. The echo application receives an authenticated datagram and sends its bytes back on the same session.

## Run it

Build the binary and generate separate identities for the two peers.

```sh
cargo build --locked
target/debug/adp keygen server.seed > server.pub
target/debug/adp keygen client.seed > client.pub
target/debug/adp server 127.0.0.1:9000 server.seed
```

In another terminal, send one datagram. The CLI reads standard input through EOF and writes the echoed bytes to standard output. Binary and empty payloads work.

```sh
printf 'hello\n' | target/debug/adp client 127.0.0.1:9000 client.seed server.pub
```

`keygen` creates a new 64-byte private ML-KEM seed and prints the base64-encoded public key. Keep each seed on its own peer. Give the client an authentic copy of `server.pub` out of band. The demo accepts any client that proves possession of its identity key. Both commands use the 16-byte application identifier `com.acme.echo/v1`.

## Sessions

`Client::connect` returns a persistent client. Call `send` and `recv` for each datagram. A Tokio task answers keep-alives while the application is idle. After expiry or a local endpoint change, drop the client and connect again.

The server dispatches datagrams by session ID.

```rust
loop {
    let (sid, bytes) = server.recv().await?;
    server.send(&sid, &bytes).await?;
}
```

`Server::recv` drives handshakes and timers. It yields only application data, along with the session ID. `server.session(&sid)` exposes the peer identity and verified address. Both roles use the same [Session](adp/session.rs) for traffic keys, record authentication and keep-alives. The demo bounds the server table at 4,096 live sessions. As with UDP, a slow receiver can lose datagrams.

The [handshake](adp/handshake.rs) uses RustCrypto's `ml-kem`, `tiny-keccak` for SHA3-256 and KMAC256, and `chacha20poly1305` for XChaCha20-Poly1305. Run `cargo test --locked` for the protocol and loopback tests.

The [Tamarin proofs](verification/README.md) cover handshake transcripts, key compromise, session uniqueness, datagram authentication and secrecy, and replay across sessions. They also check when a keep-alive reply confirms receipt of `ACK`.
