# ADP echo

This Rust demo implements the [five-flight ADP handshake](src/specification.md#3-handshake-sequence). One Tokio server handles multiple sessions on a single UDP socket. It echoes each authenticated datagram on the same session.

## Run it

Build the binary and generate separate identities for the two peers.

```sh
cargo build --locked
target/debug/adp keygen server.seed > server.pub
target/debug/adp keygen client.seed > client.pub
target/debug/adp server 127.0.0.1:9000 server.seed client.pub
```

In another terminal, send one datagram. The CLI reads standard input through EOF and writes the echoed bytes to standard output. Binary and empty payloads work.

```sh
printf 'hello\n' | target/debug/adp client 127.0.0.1:9000 client.seed server.pub
```

`keygen` creates a 64-byte private ML-KEM seed and prints the base64-encoded public key. Keep each seed on its own peer. Both commands use the 16-byte application identifier `com.acme.echo/v1`. The client combines it with the server’s identity hash in the [target hint](src/specification.md#identity-ref).

The demo uses trusted public-key files in place of on-chain vote-account bindings. Give the client an authentic copy of `server.pub`. Pass one or more client public-key files after `server.seed`. The server loads them at startup and silently rejects unknown or ambiguous 16-byte identity references.

## Sessions

`Client::connect_with_data` sends the first application datagram as flight five, immediately after verifying `ACK`. The CLI uses this path. For an idle connection, `Client::connect` confirms with a `PONG` carrying the ACK token. Both return a persistent client with `send` and `recv`. A Tokio task answers keep-alives while the application is idle. After expiry or a local endpoint change, drop the client and connect again.

`Server::bind` takes the local address, server identity, application ID and an iterator of trusted `PublicKey` values. The server dispatches datagrams by session ID.

```rust
loop {
    let (sid, bytes) = server.recv().await?;
    server.send(&sid, &bytes).await?;
}
```

`Server::recv` drives handshakes and timers. It delivers the confirming `DATA` immediately. Pending sessions stay hidden from `server.session(&sid)` and cannot send application data. After confirmation the session exposes the peer identity and verified address. Both roles share the [record and keep-alive code](adp/session.rs). The server holds up to 4,096 pending and confirmed sessions in total.

The [handshake](adp/handshake.rs) uses RustCrypto's `ml-kem`, `tiny-keccak` for SHA3-256 and KMAC256, and `chacha20poly1305` for XChaCha20-Poly1305. Run `cargo test --locked` for the protocol and loopback tests.

The [Tamarin proofs](verification/README.md) cover the current handshake, key compromise, record protection and keep-alives. They check that B waits for authenticated `DATA` or a matching `PONG` before accepting A.
