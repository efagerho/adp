# Authenticated Datagram Protocol (ADP) Specification

## 1. Protocol Requirements and Trust Assumptions

ADP provides mutually authenticated UDP datagrams between Solana validators. Initiator A can send its first application datagram to responder B after **four handshake datagrams and two round trips**. Each [handshake](#3-handshake-sequence) datagram fits the 1,232-byte UDP payload budget at the IPv6 minimum MTU. B verifies [return routability](#return-routability) before retaining per-peer state.

<a id="setup"></a>**Validator keys.** Each validator `X` generates a static [ML-KEM-768](#2-cryptographic-suite-and-global-state) key pair `(pk_X, sk_X) ← KeyGen()` and keeps `sk_X` private. ADP assumes each on-chain vote account binds a validator identity to its ADP public key `pk_X`. Both peers know these authenticated bindings before setup. A selects B’s key from B’s vote account. Neither peer transmits its static key.

<a id="app-id"></a>**Application identity.** Both peers configure the same public, opaque 16-byte `App_ID` (e.g., ASCII `com.acme.sync/v1`). Incompatible applications or versions MUST use distinct identifiers.

<a id="identity-ref"></a>**Target hint and identity reference.** Let `H := SHA3-256` and `pk_X` denote the 1,184-byte public key encoding. `||` denotes byte concatenation. Quoted labels are ASCII, hexadecimal constants occupy one byte and slices exclude the upper bound.

```text
id_X         := H(pk_X)
Target_Hint  := H("ADP-target" || 0x01 || App_ID || id_B)[0..16]
Identity_Ref := id_A[0..16]
```

A sends `Target_Hint` in [`INIT`](#init) and encrypts `Identity_Ref` in [`AUTH`](#auth). The reference selects a candidate key. The [key schedule](#4-key-derivation) binds the full `App_ID` and both 32-byte identity hashes. The [fifth flight](#confirmation) proves possession of `sk_A`.

## 2. Cryptographic Suite and Global State

ADP version 1 (`0x01`) uses a fixed suite and carries no certificates. Peers MUST reject other versions.

| Operation | Algorithm | Parameters |
|---|---|---|
| Static and ephemeral KEM | ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) | 1,184-byte public key, 1,088-byte ciphertext, 32-byte shared secret |
| Identity and transcript hash | SHA3-256 ([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)) | 32-byte digest |
| Key derivation and MAC | KMAC256 ([SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final), [SP 800-108 Rev. 1, §4.4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf#page=19)) | 32-byte output, distinct [customization string](#4-key-derivation) per purpose |
| Authenticated encryption (AEAD) | `AEAD_XChaCha20_Poly1305` ([draft-irtf-cfrg-xchacha-03, §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2)) | 32-byte key, 24-byte nonce, 16-byte tag |

Sample a fresh random nonce for each encryption except [`AUTH`](#auth), whose nonce is derived to make it fit within a single UDP packet.

Every five seconds B starts a new epoch with `K_curr ← {0,1}²⁵⁶`. B seals [cookies](#cookie) under `K_curr`, retains the preceding key as `K_prev` and erases older keys. Each cookie remains valid for the rest of its epoch and the entire next epoch.

## 3. Handshake Sequence

The first four datagrams are [`INIT`](#init), [`CHALLENGE`](#challenge), [`AUTH`](#auth) and [`ACK`](#ack). A’s first [`DATA`](#data) doubles as key confirmation. If idle, A sends [`PONG`](#pong) instead. B can reply as soon as it verifies either packet.

[![A sends Target_Hint, Nonce_A and epk_A in INIT. B returns CHALLENGE. A sends one AUTH with an encrypted identity reference. B looks up A’s public key and sends an encrypted ACK. A confirms the session key with DATA or PONG.](handshake-sequence.svg?combined-hint)](handshake-sequence.svg?combined-hint)

Braces denote authenticated encryption. The diagram shows selected fields. ADP follows the encapsulation order of [KEM-based EDHOC](https://datatracker.ietf.org/doc/html/draft-ietf-lake-authkem-edhoc-01#figure-1) and uses [credential references](https://www.rfc-editor.org/rfc/rfc9528.html#section-3.5.3).

## 4. Key Derivation

`ε` denotes the empty string. `INIT` and `AUTH` denote the complete UDP payloads.

```text
D(label, key, msg) := KMAC256(key, msg, 256, "ADP-" || label || 0x01)
```

**Ephemeral exchange.** B encapsulates to A’s fresh public key `epk_A`. A decapsulates `ct_E` with `esk_A`. B seals `k_E || T_E` in the [cookie](#cookie) so it can recover both values from `AUTH`.

```text
T_E := H(INIT || ct_E)
k_E := D("ephemeral", ss_E, T_E || id_B)
```

**Identity protection.** A encapsulates to `pk_B`. B decapsulates `ct_B` after opening the returned cookie. The first 1,194 bytes of `AUTH` form the associated data `AAD_R`. Each attempt uses one key and nonce pair to seal the reference exactly once.

```text
AAD_R      := 0x01 || 0x03 || Cookie || ct_B
T_B        := H(T_E || App_ID || id_B || AAD_R)
k_B        := D("responder", k_E || ss_B, T_B)
K_ref      := D("reference", k_B, ε)
Nonce_ref  := D("reference-nonce", k_B, ε)[0..24]
K_ack      := D("ack", k_B, ε)
AUTH       := AAD_R || Seal(K_ref, Nonce_ref, AAD_R, Identity_Ref)
```

**Session keys.** B encapsulates to the unique `pk_A` selected by the reference. A opens [`ACK`](#ack) under `K_ack` before decapsulating `ct_A`. Both peers bind the cleartext ACK fields, the encapsulation, B’s [observed address](#observed-addr) and the [confirmation token](#confirmation) to the session.

<a id="sid"></a>The 16-byte `SID` identifies the session. `K_A2B` and `K_B2A` protect [traffic](#5-connection-state) in opposite directions.

```text
Cookie_Prefix := Cookie[0..16]
AAD_ACK       := 0x01 || 0x04 || Cookie_Prefix
T_A           := H(T_B || AUTH || AAD_ACK || Nonce_ACK || ct_A
                   || Observed_Addr || Token || App_ID || id_A || id_B)
master        := D("master", k_B || ss_A, T_A)
K_A2B         := D("a2b", master, ε)
K_B2A         := D("b2a", master, ε)
SID           := D("sid", master, ε)[0..16]
Server_MAC    := D("sack", master, T_A || SID)
```

Erase ephemeral private keys, shared secrets, intermediate keys and `master` as soon as their last use completes, including on failure or timeout. [Retries](#retries) reuse packet bytes.

## 5. Connection State

A accepts B after verifying [`ACK`](#ack). B creates a **pending** session after validating [`AUTH`](#auth) and deriving the session keys. Anyone can encapsulate to `pk_B`, so a valid reference alone cannot authenticate A. Until [confirmation](#confirmation), B sends no application data and delivers none to the application.

<a id="canon-addr"></a>Both peers encode `verified_addr` as `canon_addr(ip, port)`, an 18-byte canonical socket address. The first 16 bytes hold the IPv6 address in network byte order. For IPv4, use the IPv4-mapped form (`::ffff:a.b.c.d`), consisting of ten zero bytes, two `0xff` bytes, and the four IPv4 address bytes in network order. The final two bytes hold the UDP port in big-endian order.

| Role | Peer identity | Verified endpoint (`verified_addr`) | Send key (`K_tx`) | Receive key (`K_rx`) |
|---|---|---|---|---|
| A | `id_B` | B’s expected endpoint, checked on `ACK` | `K_A2B` | `K_B2A` |
| B | `id_A` | A’s source endpoint, verified on `AUTH` | `K_B2A` | `K_A2B` |

<a id="confirmation"></a>**Key confirmation.** B includes a fresh 16-byte `Token` in `ACK`. After accepting B, A immediately sends its first [`DATA`](#data) or echoes the token in [`PONG`](#pong). For a pending `SID`, B accepts only a valid `DATA` or a valid `PONG` matching that token from the verified endpoint. B then accepts A and, for `DATA`, delivers the same datagram. The [initial keep-alive](#8-keep-alive) bounds the wait.

## 6. Packet Wire Formats and Byte Layouts

Each packet starts with a one-byte `Version` (`0x01`) and a one-byte `Type`. Check lengths and types before processing. Apply the FIPS 203 checks to all ML-KEM keys, including those from vote accounts. Silently discard packets that fail any check. Offsets start at zero and the final offset is exclusive. Field widths are schematic.

<div id="init"></div>

[![INIT from A to B, 1,218 bytes. Version, Type, Target_Hint, Nonce_A, epk_A.](packet-layouts/init.svg?combined-hint)](packet-layouts/init.svg?combined-hint)

For each new attempt A samples `(epk_A, esk_A) ← KeyGen()` and `Nonce_A ← {0,1}¹²⁸`. The nonce MUST be unique among pending attempts to that endpoint. B checks [`Target_Hint`](#identity-ref) against its configured [`App_ID`](#app-id) and `id_B`. B MUST discard a mismatch before validating `epk_A` or encapsulating to it.

<div id="challenge"></div>

[![CHALLENGE from B to A, 1,210 bytes. Version, Type, Nonce_A, Cookie, ct_E. The cookie seals k_E and T_E.](packet-layouts/challenge.svg)](packet-layouts/challenge.svg)

B computes `(ss_E, ct_E) ← Encaps(epk_A)`, [derives](#4-key-derivation) `k_E` and `T_E`, and echoes `Nonce_A`. An optimized implementation can perform one ML-KEM-768 encapsulation in under 4 µs and one ML-KEM-512 encapsulation in under 3 µs.

<a id="cookie"></a>B binds the 104-byte `Cookie` to the [source address](#canon-addr) of `INIT`, then erases `ss_E` and `k_E`.

```text
Nonce_C ← {0,1}¹⁹²
AAD_C  := App_ID || canon_addr(src_ip, src_port)
Cookie := Nonce_C || Seal(K_curr, Nonce_C, AAD_C, k_E || T_E)
```

A matches the source endpoint and echoed `Nonce_A` to a pending attempt. On the first match A computes `ss_E := Decaps(esk_A, ct_E)` and derives `k_E` using its original `INIT`. A erases `esk_A` and `ss_E`.

<div id="auth"></div>

[![AUTH from A to B, 1,226 bytes. Version, Type, Cookie, ct_B, Encrypted_Ref, Tag.](packet-layouts/auth.svg)](packet-layouts/auth.svg)

A computes `(ss_B, ct_B) ← Encaps(pk_B)` and returns the cookie verbatim. It [seals](#4-key-derivation) the 16-byte [`Identity_Ref`](#identity-ref) under `K_ref`. The derived `Nonce_ref` occupies no wire bytes.

B opens `Cookie` under `K_curr` or `K_prev`, using its configured `App_ID` and the source of `AUTH` for `AAD_C`. B MUST validate the cookie before retaining state or decapsulating `ct_B`. B recovers `k_E` and `T_E`, computes `ss_B := Decaps(sk_B, ct_B)` and opens `Encrypted_Ref || Tag` with `K_ref`, `Nonce_ref` and `AAD_R`.

B resolves the reference against the on-chain bindings. It silently discards `AUTH` unless exactly one validator and static key `pk_A` match. Both peers use their full [identity hashes](#setup) for key derivation.

<div id="ack"></div>

[![ACK from B to A, 1,212 bytes. Version, Type, Cookie_Prefix, Nonce_ACK, Ciphertext, Tag. The encrypted fields are ct_A, Observed_Addr, Token and Server_MAC.](packet-layouts/ack.svg)](packet-layouts/ack.svg)

<a id="observed-addr"></a>B computes `(ss_A, ct_A) ← Encaps(pk_A)`. It sets `Observed_Addr := canon_addr(src_ip, src_port)` from `AUTH`, samples `Token ← {0,1}¹²⁸` and `Nonce_ACK ← {0,1}¹⁹²`, and [derives](#4-key-derivation) the pending session keys and `Server_MAC`.

```text
P_ACK := ct_A || Observed_Addr || Token || Server_MAC
ACK   := AAD_ACK || Nonce_ACK || Seal(K_ack, Nonce_ACK, AAD_ACK, P_ACK)
```

<a id="cookie-prefix"></a>A matches the source endpoint and `Cookie_Prefix` to its pending attempt and opens the ciphertext under `K_ack`. Only after the tag verifies does A compute `ss_A := Decaps(sk_A, ct_A)`, derive the session keys and verify `Server_MAC` in constant time. On success A sends [key confirmation](#confirmation).

<a id="retries"></a>**Retries.** A sets a finite setup deadline covering all attempts. On expiry it discards pending state and stops.

- **Awaiting `CHALLENGE`.** On timeout A starts a fresh `INIT` with a new ephemeral key pair and nonce, doubling the timeout. Without an RTT estimate the initial timeout is one second. [RFC 8085 §3.1.1](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.1)
- **Awaiting `ACK`.** A may send `AUTH` only within five seconds of sending `INIT`, the [minimum cookie lifetime](#2-cryptographic-suite-and-global-state). A retransmits the exact bytes one and three seconds after the first `AUTH` within this window. An identical `CHALLENGE` triggers an immediate repeat without changing the schedule. A discards conflicting challenges. If the window closes without a verified `ACK`, A starts a fresh attempt.
- **Duplicate `AUTH`.** While the cookie remains valid, B answers an exact duplicate from the same endpoint with the original `ACK` for the pending or accepted session. This preserves `ct_A`, `SID` and the confirmation deadline. B discards conflicting uses of a consumed cookie and duplicates for retired sessions.

<div id="data"></div>

[![Bidirectional DATA packet, 58 + L bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/data.svg)](packet-layouts/data.svg)

A may send `DATA` after verifying `ACK`. B may send `DATA` only after [key confirmation](#confirmation). `L` is the ciphertext length in bytes. The [transport rules](#7-fire-and-forget-data-transport-and-session-lifecycle) define the nonce, ciphertext, and tag for all three session packet types.

<div id="ping"></div>

[![Bidirectional PING packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/ping.svg)](packet-layouts/ping.svg)

`PING` (`0x06`) challenges the peer on this `SID` as part of the [keep-alive](#8-keep-alive) exchange. The AEAD plaintext is a 16-byte `Token`.

<div id="pong"></div>

[![Bidirectional PONG packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/pong.svg)](packet-layouts/pong.svg)

`PONG` (`0x07`) echoes the decrypted `Token` from `ACK` or a valid `PING` on the same `SID`, sealed in the reverse direction.

## 7. Fire-and-Forget Data Transport and Session Lifecycle

For each `DATA`, `PING`, or `PONG` packet, the sender samples `Nonce ← {0,1}¹⁹²` and uses the header as associated data `AAD := 0x01 || Type || SID`. It seals the plaintext under `K_tx` with that nonce and AAD, then sends `AAD || Nonce || Ciphertext || Tag`.

ADP adds 58 bytes to each `DATA` payload. With base IP headers and a 1,500-byte MTU, the largest unfragmented plaintext is 1,414 bytes over IPv4 or 1,394 bytes over IPv6. At the 1,280-byte IPv6 minimum MTU, the limit is 1,174 bytes.

The receiver requires at least 58 bytes for `DATA` and exactly 74 bytes for `PING` or `PONG`. It checks that `SID` identifies an accepted session or a [pending confirmation](#confirmation) at B and that `canon_addr(src_ip, src_port) = verified_addr`, then verifies the AEAD tag under `K_rx` with the same AAD. If any check fails, the receiver silently discards the packet.

The receiver delivers only `DATA` plaintext to the application, including empty payloads. It handles `PING` and `PONG` as [keep-alives](#8-keep-alive). No session packet changes `verified_addr`.

<a id="session-lifetime"></a>A live session retains its `SID` and traffic keys while both endpoints remain stable. If a peer’s local IP address or UDP port changes, it retires all sessions bound to the old endpoint. To resume after a move or expiry, A starts a fresh handshake and verifies `ACK` before sending `DATA` on the new `SID`.

## 8. Keep-alive

**Initial confirmation.** The token in `ACK` starts B’s first probe round. A valid [confirmation](#confirmation) completes it. If still pending 15 seconds after the first `ACK`, B sends a [`PING`](#ping) with the same token. A answers with `PONG`. B retires an unconfirmed session 30 seconds after the first `ACK`. Neither peer retransmits application data.

**Regular rounds.** Each peer starts a round every 30 seconds from its own acceptance of the session. It sends a `PING` carrying a fresh `Token ← {0,1}¹²⁸`. The receiver echoes the token in [`PONG`](#pong). After 15 seconds without a matching reply, the sender retries once with the same token and a fresh nonce.

A round fails if no `PONG` matches the outstanding token and `SID` within 30 seconds of the first `PING`. Silently discard late or unmatched replies. Each peer retires the session after two consecutive failed regular rounds. A successful round resets the failure count.

## 9. Security Properties Satisfied

- **Mutual authentication.** With authentic [vote-account bindings](#setup), A verifies B’s possession of `sk_B` via `ACK`. B verifies A’s possession of `sk_A` via the first valid `DATA` or matching `PONG`. The encrypted reference alone establishes no such proof.
- **Post-quantum forward secrecy.** For a passively recorded honest exchange, later disclosure of both static private keys leaves the ephemeral contribution unavailable once the peers erase their temporary secrets and B erases the cookie sealing key. This protects past traffic and the encrypted reference under the security assumptions of the suite. NIST Category 3 describes the [KEM parameter set](https://csrc.nist.gov/pubs/fips/203/final).
- **Initiator identity privacy.** The reference key depends on both `ss_E` and `ss_B`. A passive observer or an impostor issuing a challenge without `sk_B` cannot read the reference. The validator identities themselves are public on-chain.
- <a id="return-routability"></a>**Return routability.** If the sealing key remains secret, a valid cookie binds `INIT` and `AUTH` to the same observed source IP and port. This assumes an off-path adversary cannot observe the challenge. The cookie expires at the second epoch boundary after issuance, five to ten seconds later.
- **Amplification.** Before validating the cookie B retains no per-peer state and performs one ML-KEM encapsulation per challenge. The 1,210-byte `CHALLENGE` is smaller than the 1,218-byte `INIT`.
- **Session binding.** The key schedule binds both full identities, `App_ID`, the ephemeral key, all three KEM ciphertexts, the encrypted reference, the cookie, the observed endpoint and the token. Directional keys separate traffic. Only the fifth flight and subsequent packets carry `SID`.
- **Address reporting.** `ACK` authenticates B’s view of A’s NAT mapping. A can detect an unexpected relay address if it knows its expected mapping.

## 10. Standard Security Properties Not Satisfied

- **Cookie-key compromise.** Disclosure of a live sealing key bypasses the address check and exposes `k_E` from cookies sealed under that key. For a recorded honest exchange, adding `sk_B` exposes the reference and the contents of `ACK`. Recovering traffic keys still requires the initiator contribution `ss_A`. The cookie key alone cannot confirm a session for another validator.
- **Pending sessions.** A reachable sender who knows a validator’s public reference can cause B to create pending state. Only the fifth flight authenticates that validator.
- **Traffic privacy.** Observers can test candidate `App_ID` and `pk_B` pairs against the public `Target_Hint`. IP addresses, ports, packet sizes and timing remain visible. Known validator endpoints can identify the initiator despite reference encryption.
- **Intra-session replay protection.** A valid `DATA` packet can be accepted repeatedly while its `SID` is active. This includes the datagram that confirmed A’s key.
- **Non-repudiation.** Symmetric authentication gives neither peer transferable proof of message authorship.

## 11. Design Questions

### Can B limit pending sessions by validator identity?

On flight three, B verifies the source IP and port and allocates a [pending session](#5-connection-state). A reachable sender can claim any validator’s public `Identity_Ref` and exhaust that validator’s quota if B charges it then. Only [flight five](#confirmation) proves possession of `sk_A`.

A global cap bounds total state. A sender with many IPv6 addresses can evade per-address limits. Authenticating A before allocation would let B enforce one admission quota per validator across all endpoints.

### Can A send a full fifth datagram if B defers allocation?

**With static keys only, yes.** A sends `ct_B` and its encrypted reference in `INIT`. B returns `ct_A` and an address-bound cookie sealing the reference and an authentication key derived from both KEM secrets. On flight three, B verifies the returned cookie and A’s MAC before allocating state. After `ACK`, A can send [1,174 application bytes](#7-fire-and-forget-data-transport-and-session-lifecycle) in one datagram. Later compromise of both static private keys exposes recorded traffic.

**With forward secrecy**, we have found no ML-KEM-768 exchange that also meets both requirements with one datagram per flight. The static variant’s `INIT` fills the 1,232-byte budget. Adding A’s ephemeral public key to its 138-byte `AUTH` would require **1,322 bytes**. If B sent an ephemeral key in a compact `ACK`, the fifth datagram would leave only **86 application bytes** after the 1,088-byte KEM ciphertext and 58 bytes of [record overhead](#data).

An [ML-KEM-512](#should-the-ephemeral-key-use-ml-kem-512) ephemeral key would fit. Its [800-byte public key and 768-byte ciphertext](https://www.rfc-editor.org/rfc/rfc9936.html#appendix-B) would bring `AUTH` to 938 bytes and `ACK` to 834 bytes. Forward secrecy would then rely on a Category 1 KEM.

### What would a third round trip buy?

A seven-flight proposal adds a [stateless address check](https://www.rfc-editor.org/rfc/rfc9147.html#section-5.1) before the static-key exchange. B precomputes one independent ML-KEM-768 key pair per [five-second epoch](#2-cryptographic-suite-and-global-state).

1. **Flights 1–2.** A pads `INIT` to cover the reply. B returns its epoch public key and a cookie authenticating the source IP and port, application, target, nonce and epoch public key. B computes one MAC per request.
2. **Flights 3–4.** A returns the cookie with `ct_B` and its encrypted reference. B checks the cookie before any per-client KEM operation, then sends `ct_A` and the authentication cookie.
3. **Flights 5–6.** A encapsulates to B’s epoch key and authenticates the ciphertext in its 1,226-byte `AUTH`. B verifies the cookie and client MAC before decapsulation or allocation. Both peers derive traffic keys from the static and ephemeral secrets and the full transcript. B confirms the exchange in `ACK`.
4. **Flight 7.** A sends a full `DATA` datagram or an idle `PONG`.

This would spare B the [current encapsulation](#challenge) on each spoofed `INIT`. Reachable senders could still trigger KEM work. Sessions in one epoch share B’s ephemeral key, so forward secrecy depends on B erasing that key after the overlap with the next epoch. This proposal has yet to be verified.

### Should payload encryption be optional?

ADP encrypts application payloads. An authentication-only mode could use a MAC. Any choice signalled in `INIT` would need to remain bound to the authenticated transcript.

### Should the ephemeral key use ML-KEM-512?

Using ML-KEM-512 for `epk_A` while keeping both static keys at ML-KEM-768 could reduce the CPU cost of encapsulation for each `CHALLENGE`, improving B’s resistance to CPU exhaustion during an `INIT` flood. After compromise of both static keys, forward secrecy would then rely on a [NIST Category 1 KEM instead of Category 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48).

With a 104-byte cookie, `INIT` would shrink to 834 bytes and `CHALLENGE` to 890 bytes. Requiring 56 bytes of padding in `INIT` would prevent response amplification. The packet count would stay the same.
