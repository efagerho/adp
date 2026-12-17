# Authenticated Datagram Protocol (ADP) Specification

## 1. Protocol Requirements and Trust Assumptions

ADP provides mutually authenticated UDP datagrams between Solana validators. After **two round trips**, initiator A can send a full [`DATA`](#data) packet in flight five. At the IPv6 minimum MTU, each [handshake](#3-handshake-sequence) datagram fits in 1,232 UDP payload bytes and the first `DATA` packet can carry **1,174 application bytes**.

**Responder B MUST retain no per-attempt or per-peer handshake state until it verifies the source IP and UDP port and authenticates A.** Both checks complete on [`AUTH`](#auth) in flight three. B can then apply admission limits by validator identity across all source addresses.

The [fixed suite](#2-cryptographic-suite-and-global-state) uses static ML-KEM-768 keys for authentication and a fresh ML-KEM-512 key pair for [traffic forward secrecy](#forward-secrecy).

<a id="setup"></a>**Validator keys.** Each validator `X` generates a static [ML-KEM-768](#2-cryptographic-suite-and-global-state) key pair `(pk_X, sk_X) ← KeyGen₇₆₈()` and keeps `sk_X` private. ADP assumes each on-chain vote account binds a validator identity to its ADP public key `pk_X`. Both peers know these authenticated bindings before setup. A selects B’s key from B’s vote account. Neither peer transmits its static key.

<a id="app-id"></a>**Application identity.** Both peers configure the same public, opaque 16-byte `App_ID` (e.g., ASCII `com.acme.sync/v1`). Incompatible applications or versions MUST use distinct identifiers.

<a id="identity-ref"></a>**Target hint and identity reference.** Let `H := SHA3-256` and `pk_X` denote the 1,184-byte public key encoding. `||` denotes byte concatenation. Quoted labels are ASCII, hexadecimal constants occupy one byte and slices exclude the upper bound.

```text
id_X         := H(pk_X)
Target_Hint  := H("ADP-target" || 0x01 || App_ID || id_B)[0..16]
Identity_Ref := id_A[0..16]
```

A sends `Target_Hint` and an encrypted `Identity_Ref` in [`INIT`](#init). The reference selects a candidate key. [`AUTH`](#auth) proves possession of `sk_A`. The [key schedule](#4-key-derivation) binds the full `App_ID` and both 32-byte identity hashes.

## 2. Cryptographic Suite and Global State

ADP version 1 (`0x01`) uses a fixed suite and carries no certificates. Peers MUST reject other versions.

| Operation | Algorithm | Parameters |
|---|---|---|
| Static KEM (Category 3) | ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) | 1,184-byte public key, 1,088-byte ciphertext, 32-byte shared secret |
| Ephemeral KEM (Category 1) | ML-KEM-512 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) | 800-byte public key, 768-byte ciphertext, 32-byte shared secret |
| Identity and transcript hash | SHA3-256 ([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)) | 32-byte digest |
| Key derivation and MAC | KMAC256 ([SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final), [SP 800-108 Rev. 1, §4.4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf#page=19)) | 32, 88 or 96 output bytes per [derivation](#4-key-derivation) |
| Authenticated encryption (AEAD) | `AEAD_XChaCha20_Poly1305` ([draft-irtf-cfrg-xchacha-03, §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2)) | 32-byte key, 24-byte nonce, 16-byte tag |

At startup B samples a cookie key `K_curr ← {0,1}²⁵⁶`. Every five seconds B erases any `K_prev`, sets `K_prev := K_curr` and samples a fresh `K_curr ← {0,1}²⁵⁶`. A [cookie](#cookie) expires at the second epoch boundary after issuance. These keys and the authenticated directory are independent of incoming attempts.

## 3. Handshake Sequence

[![B retains no state after CHALLENGE. On AUTH, B verifies A and the source address before allocating state. ACK carries the ephemeral ciphertext. A sends 1,174 application bytes in the fifth datagram or a PONG if idle.](handshake-sequence.svg)](handshake-sequence.svg)

Braces denote authenticated encryption. The diagram omits the two-byte [packet header](#6-packet-wire-formats-and-byte-layouts) from the field lists but counts it in each size.

[`INIT`](#init) and [`CHALLENGE`](#challenge) establish two static KEM secrets. B seals the information needed to authenticate A in the [cookie](#cookie) and retains no per-attempt state. In [`AUTH`](#auth), A returns the cookie and authenticates its fresh ML-KEM-512 public key. B verifies the source endpoint and A’s identity before [allocating state](#sid).

B sends the ephemeral ciphertext in [`ACK`](#ack), completing the key exchange in flight four. In flight five, an ordinary [`DATA`](#data) packet both [confirms the traffic keys](#confirmation) and delivers application data. A sends [`PONG`](#pong) instead only if idle.

## 4. Key Derivation

`ε` denotes the empty string. Packet names in equations denote complete UDP payloads. `Seal` returns the ciphertext followed by its tag. All random samples are independent. KEM subscripts identify the ML-KEM parameter set.

Request exactly `ℓ` bits from KMAC256 (default 256). Split each multi-field output into [disjoint byte ranges](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf#page=23) in the order shown.

```text
D(label, key, msg, ℓ = 256) := KMAC256(key, msg, ℓ, "ADP-" || label || 0x01)
```

**Reference protection.** A encapsulates to `pk_B`. B decapsulates `ct_B` with `sk_B`. Both derive the 32-byte reference key, 24-byte nonce and 32-byte challenge key in one call. A seals the reference once per attempt. `ZeroPad` is 78 zero bytes.

```text
(ss_B, ct_B)               ← Encaps₇₆₈(pk_B)
K_ref || Nonce_ref || K_ch := D("initial", ss_B, ε, 704)
Nonce_A                    ← {0,1}¹²⁸
AAD_R                      := 0x01 || 0x01 || Target_Hint || Nonce_A || ct_B || ZeroPad
INIT                       := AAD_R || Seal(K_ref, Nonce_ref, AAD_R, Identity_Ref)
```

**Stateless challenge.** B encapsulates to the unique `pk_A` selected by the reference. A opens [`CHALLENGE`](#challenge) before decapsulating `ct_A` with `sk_A`. `Observed_Addr` is the [canonical source address](#canon-addr) of `INIT`. B seals the authentication key `k` and the reference inside the [cookie](#cookie).

```text
(ss_A, ct_A)     ← Encaps₇₆₈(pk_A)
Nonce_C          ← {0,1}¹⁹²
Fields           := ct_A || Observed_Addr
T                := H(INIT || Fields || Nonce_C || App_ID || id_A || id_B)
k                := D("auth", ss_A || ss_B, T)
AAD_C            := App_ID || id_B || Observed_Addr
Cookie           := Nonce_C || Seal(K_curr, Nonce_C, AAD_C, Identity_Ref || k)
CHALLENGE_Header := 0x01 || 0x02 || Cookie
AAD_CH           := CHALLENGE_Header || INIT
CHALLENGE        := CHALLENGE_Header || Seal(K_ch, Nonce_C, AAD_CH, Fields)
```

Both peers construct `AAD_CH` locally from the 90-byte header and the complete `INIT`. B sends only the header and sealed fields. The cookie and challenge use the same `Nonce_C` under independent keys. After sending `CHALLENGE`, B retains neither `k` nor the static KEM secrets. It recovers `k` from the returned cookie.

**Client authentication.** After opening `CHALLENGE`, A derives `k` and generates a fresh ML-KEM-512 key pair. Each peer hashes the 890-byte `AUTH_Header` once and reuses `H_auth` in the final transcript.

```text
(epk_A, esk_A) ← KeyGen₅₁₂()
AUTH_Header    := 0x01 || 0x03 || Cookie || epk_A
H_auth         := H(AUTH_Header)
Client_MAC     := D("client", k, H_auth || App_ID || id_A || id_B)
AUTH           := AUTH_Header || Client_MAC
```

**Ephemeral exchange.** After verifying `AUTH`, B encapsulates once to `epk_A`. A recovers `ss_E := Decaps₅₁₂(esk_A, ct_E)` from `ACK`.

```text
(ss_E, ct_E)  ← Encaps₅₁₂(epk_A)
Cookie_Prefix := Cookie[0..16]
ACK_Header    := 0x01 || 0x04 || Cookie_Prefix || ct_E
```

**Session keys and server authentication.** The final hash binds `H_auth`, `Client_MAC` and the 786-byte `ACK_Header`. Both peers derive two 32-byte traffic keys, a 16-byte `SID` and a 16-byte initial [confirmation token](#confirmation) in one call.

```text
T_final                        := H(H_auth || Client_MAC || ACK_Header)
master                         := D("master", k || ss_E, T_final)
K_A2B || K_B2A || SID || Token := D("traffic", master, ε, 768)
Server_MAC                     := D("server", master, T_final || SID)
ACK                            := ACK_Header || Server_MAC
```

Erase transient secrets after their last use, including on failure or timeout. A retains `esk_A` only until it verifies `ACK` or abandons the attempt. B erases `ss_E` after deriving `master`. [Retries](#retries) reuse packet bytes.

## 5. Connection State

<a id="sid"></a>**Admission (flight three).** The cookie verifies the source IP and port. `Client_MAC` authenticates A and binds `epk_A` to this attempt. Only after both checks and validation of `epk_A` may B charge A’s quota, cache a reply or allocate a session. B creates at most one pending session per cookie, indexed by the 16-byte `SID`. It MUST reject a collision with any live or pending session.

<a id="canon-addr"></a>Both peers encode `verified_addr` as `canon_addr(ip, port)`, an 18-byte canonical socket address. The first 16 bytes hold the IPv6 address in network byte order. For IPv4, use the IPv4-mapped form (`::ffff:a.b.c.d`), consisting of ten zero bytes, two `0xff` bytes, and the four IPv4 address bytes in network order. The final two bytes hold the UDP port in big-endian order.

| Role | Peer identity | Verified endpoint (`verified_addr`) | Send key (`K_tx`) | Receive key (`K_rx`) |
|---|---|---|---|---|
| A | `id_B` | B’s expected endpoint, checked on `ACK` | `K_A2B` | `K_B2A` |
| B | `id_A` | A’s source endpoint, verified on `AUTH` | `K_B2A` | `K_A2B` |

<a id="confirmation"></a>**Key confirmation (flight five).** After verifying `ACK`, A immediately sends [`DATA`](#data) or, if idle, a [`PONG`](#pong) carrying the derived `Token`. B activates the pending session on the first valid `DATA` or matching `PONG` from the verified endpoint. For `DATA`, B delivers that same packet’s plaintext, even if empty. Until confirmation B sends no application data. The [initial keep-alive](#8-keep-alive) bounds the wait.

## 6. Packet Wire Formats and Byte Layouts

Each packet starts with a one-byte `Version` (`0x01`) and a one-byte `Type`. Check lengths and types before processing. Apply the FIPS 203 checks to all ML-KEM public keys. Compare MACs in constant time. Silently discard packets that fail any check. Offsets start at zero and the final offset is exclusive. Field widths are schematic.

<div id="init"></div>

[![INIT from A to B, 1,232 bytes. Target_Hint, Nonce_A, ct_B, padding and encrypted reference.](packet-layouts/init.svg)](packet-layouts/init.svg)

A sends its encrypted reference and pads `INIT` with 78 zero bytes to cover the reply. B checks the hint and padding before decapsulating `ct_B`. It opens the reference and requires exactly one matching validator and public key.

<div id="challenge"></div>

[![CHALLENGE from B to A, 1,212 bytes. Cookie and encrypted ct_A and Observed_Addr.](packet-layouts/challenge.svg)](packet-layouts/challenge.svg)

<a id="cookie"></a>B returns an 88-byte address-bound cookie and challenges A’s registered key. The cookie contains a 24-byte nonce, 48 encrypted bytes and a 16-byte tag. B retains no request state.

<a id="observed-addr"></a>A checks the source endpoint and opens the encrypted fields with `K_ch` and `Nonce_C`. The associated data binds the complete `INIT`. A takes `Observed_Addr` from the authenticated plaintext.

<div id="auth"></div>

[![AUTH from A to B, 922 bytes. Cookie, epk_A and Client_MAC.](packet-layouts/auth.svg)](packet-layouts/auth.svg)

A returns the cookie verbatim. B reconstructs `AAD_C` using the source of `AUTH` and opens the cookie with `K_curr` or, on failure, `K_prev`. B requires a unique match for the recovered reference, verifies `Client_MAC` and validates `epk_A` before [admission](#sid) or encapsulation.

<div id="ack"></div>

[![ACK from B to A, 818 bytes. Cookie_Prefix, ct_E and Server_MAC.](packet-layouts/ack.svg)](packet-layouts/ack.svg)

<a id="cookie-prefix"></a>B returns the 768-byte ephemeral ciphertext and authenticates the transcript. A matches the source endpoint and 16-byte cookie prefix to its attempt, decapsulates `ct_E`, derives the session keys and verifies `Server_MAC`. Only then does A accept B and send [key confirmation](#confirmation).

<a id="retries"></a>**Retries.** A sets a finite setup deadline. On expiry it discards pending state and stops.

- **Awaiting `CHALLENGE`.** On timeout A starts a fresh `INIT` with new randomness, doubling the timeout. Without an RTT estimate the initial timeout is one second. [RFC 8085 §3.1.1](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.1)
- **Awaiting `ACK`.** A may send `AUTH` only within five seconds of sending `INIT`. It retransmits identical bytes, including the same `epk_A`, one and three seconds after the first `AUTH` within this window. An identical `CHALLENGE` triggers an immediate repeat. A ignores conflicting challenges and starts a fresh attempt when the window closes.
- **Duplicate `AUTH`.** While the cookie is valid, B answers an exact duplicate from the same endpoint with the original `ACK` for a pending or active session. It preserves `ct_E`, `Token`, `SID` and the confirmation deadline. It rejects conflicting uses of a consumed cookie and duplicates for retired sessions.

<div id="data"></div>

[![Bidirectional DATA packet, 58 + L bytes. Version, Type, SID, Nonce, Ciphertext and Tag.](packet-layouts/data.svg)](packet-layouts/data.svg)

A may send `DATA` after verifying `ACK`. B may send it after [key confirmation](#confirmation). The [transport rules](#7-fire-and-forget-data-transport-and-session-lifecycle) apply to the first datagram and all subsequent records.

<div id="ping"></div>

[![Bidirectional PING packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/ping.svg)](packet-layouts/ping.svg)

`PING` (`0x06`) challenges the peer on this `SID` as part of the [keep-alive](#8-keep-alive) exchange. The AEAD plaintext is a 16-byte `Token`.

<div id="pong"></div>

[![Bidirectional PONG packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/pong.svg)](packet-layouts/pong.svg)

`PONG` (`0x07`) carries the derived `Token` for idle [confirmation](#confirmation) or echoes the token from a valid `PING` on the same `SID`.

## 7. Fire-and-Forget Data Transport and Session Lifecycle

For each `DATA`, `PING`, or `PONG` packet, the sender samples `Nonce ← {0,1}¹⁹²` and uses the header as associated data `AAD := 0x01 || Type || SID`. It seals the plaintext under `K_tx` with that nonce and AAD, then sends `AAD || Nonce || Ciphertext || Tag`.

ADP adds 58 bytes to each `DATA` payload. With base IP headers and a 1,500-byte MTU, the largest unfragmented plaintext is 1,414 bytes over IPv4 or 1,394 bytes over IPv6. At the 1,280-byte IPv6 minimum MTU, the limit is 1,174 bytes.

The receiver requires at least 58 bytes for `DATA` and exactly 74 bytes for `PING` or `PONG`. It checks that `SID` identifies a pending or active session and that `canon_addr(src_ip, src_port) = verified_addr`, then verifies the AEAD tag under `K_rx` with the same AAD. If any check fails, the receiver silently discards the packet.

Pending sessions accept only [key confirmation](#confirmation). On active sessions the receiver delivers `DATA`, including empty payloads, and handles `PING` and `PONG` as [keep-alives](#8-keep-alive). No session packet changes `verified_addr`.

<a id="session-lifetime"></a>A live session retains its `SID` and traffic keys while both endpoints remain stable. If a peer’s local IP address or UDP port changes, it retires all sessions bound to the old endpoint. To resume after a move or expiry, A starts a fresh handshake and verifies `ACK` before sending `DATA` on the new `SID`.

## 8. Keep-alive

**Initial confirmation.** B starts its first probe round with the [derived token](#4-key-derivation) when it sends `ACK`. A valid [confirmation](#confirmation) completes it. If still pending 15 seconds after the first `ACK`, B sends a [`PING`](#ping) with the same token. A answers with `PONG`. B retires an unconfirmed session 30 seconds after the first `ACK`. Neither peer retransmits application data.

**Regular rounds.** Each peer starts a round every 30 seconds, measured from `ACK` verification at A and key confirmation at B. It sends a `PING` carrying a fresh `Token ← {0,1}¹²⁸`. The receiver echoes the token in [`PONG`](#pong). After 15 seconds without a matching reply, the sender retries once with the same token and a fresh nonce.

A round fails if no `PONG` matches the outstanding token and `SID` within 30 seconds of the first `PING`. Silently discard late or unmatched replies. Each peer retires the session after two consecutive failed regular rounds. A successful round resets the failure count.

## 9. Security Properties Satisfied

- **Mutual authentication.** Given authentic [vote-account bindings](#setup) and secret cookie keys, `Client_MAC` proves A’s possession of `sk_A` and binds `epk_A` to A. `Server_MAC` authenticates B and confirms the session keys. The fifth flight confirms the same keys to B.
- <a id="forward-secrecy"></a>**Post-quantum traffic forward secrecy.** For a passively recorded honest exchange, later disclosure of both static private keys exposes `k`. Recovering the traffic keys still requires `ss_E`. Once the peers erase the ephemeral secrets, this protection relies on ML-KEM-512 ([NIST Category 1](https://www.rfc-editor.org/rfc/rfc9936.html#appendix-B)).
- **Initiator identity privacy.** A’s reference remains hidden from a passive observer who lacks both `sk_B` and the corresponding cookie key. Network metadata can still identify A.
- <a id="return-routability"></a>**Return routability.** The cookie binds `INIT` and `AUTH` to the same observed source IP and UDP port for five to ten seconds. This assumes an off-path adversary cannot observe the challenge.
- **Amplification.** The 1,212-byte `CHALLENGE` is smaller than the 1,232-byte `INIT`. The 818-byte `ACK` is smaller than the 922-byte `AUTH`.
- **Session binding.** The key schedule binds both identities, `App_ID`, the encrypted reference, all three KEM ciphertexts, the ephemeral public key, cookie and observed endpoint. Directional keys separate traffic. Only flight five and subsequent packets carry `SID`.
- **Address reporting.** `CHALLENGE` authenticates B’s view of A’s NAT mapping. A can detect an unexpected relay address if it knows its expected mapping.

## 10. Standard Security Properties Not Satisfied

- **Forward secrecy of identity.** The reference is encrypted before the ephemeral exchange. Later compromise of `sk_B` reveals recorded initiator references and observed addresses.
- **Cookie-key compromise.** Disclosure of `K_curr` or `K_prev` exposes `Identity_Ref` and `k` in cookies sealed with that key. While B accepts the key, an attacker can forge `AUTH` for any validator and source address by choosing `k`. An attacker who observes A’s `AUTH` can also use the recovered `k` to forge `ACK`. Decrypting recorded traffic from honest exchanges still requires `ss_E`.
- **CPU exhaustion.** A valid `INIT` can cost B one ML-KEM-768 decapsulation and one ML-KEM-768 encapsulation before address verification. Identity quotas apply only after authentication.
- **Traffic privacy.** Observers can test candidate `App_ID` and `pk_B` pairs against the public `Target_Hint`. IP addresses, ports, packet sizes and timing remain visible. Known validator endpoints can identify the initiator despite reference encryption.
- **Intra-session replay protection.** A valid `DATA` packet can be accepted repeatedly while its `SID` is active. This includes the datagram that confirmed A’s key.
- **Non-repudiation.** Symmetric authentication gives neither peer transferable proof of message authorship.

## 11. Design Questions

### Can B limit pending sessions by validator identity?

Yes. On flight three B verifies both the address-bound cookie and `Client_MAC` before [retaining state](#sid). A sender who controls many IPv6 addresses cannot obtain a fresh quota by changing addresses. Knowing another validator’s public reference alone cannot consume that validator’s quota.

### Why use ML-KEM-512 for the ephemeral key?

The two static keys use ML-KEM-768. With ML-KEM-512, A’s [ephemeral public key](#auth) fits in flight three (`AUTH`, 122 + 800 = 922 bytes) and B’s [ciphertext](#ack) fits in flight four (`ACK`, 50 + 768 = 818 bytes). Flight five carries only a [standard record](#data). At the IPv6 minimum MTU the application has the full `1,232 − (2 + 16 + 24 + 16) = 1,174` bytes after the header, session identifier, nonce and tag.

An ML-KEM-768 ephemeral public key would push `AUTH` to 1,306 bytes. Reversing the exchange would put B’s ephemeral public key in `ACK` and force A to send a 1,088-byte ciphertext in flight five, leaving just 86 application bytes. Using ML-KEM-512 makes [forward secrecy](#forward-secrecy) depend on a Category 1 KEM.

### What would a third round trip buy?

A seven-flight proposal adds a [stateless address check](https://www.rfc-editor.org/rfc/rfc9147.html#section-5.1) before the two static encapsulations. It moves the ephemeral public key to B, who precomputes one independent ML-KEM-768 key pair per [five-second epoch](#2-cryptographic-suite-and-global-state).

1. **Flights 1–2.** A pads `INIT` to cover the reply. B returns its epoch public key and a cookie authenticating the source IP and port, application, target, nonce and epoch public key. B computes one MAC per request.
2. **Flights 3–4.** A returns the cookie with `ct_B` and its encrypted reference. B checks the cookie before any per-client KEM operation, then sends `ct_A` and the authentication cookie.
3. **Flights 5–6.** A replaces the 800-byte public key in `AUTH` with a 1,088-byte encapsulation to B’s epoch key. The client MAC covers this ciphertext, bringing `AUTH` to 1,210 bytes. B verifies the cookie and client MAC before decapsulation or allocation. Both peers derive traffic keys from the static and ephemeral secrets and the full transcript. B confirms the exchange in a 50-byte `ACK`.
4. **Flight 7.** A sends a full `DATA` datagram or an idle `PONG`.

This would defer both static KEM operations until address verification and use a Category 3 KEM for forward secrecy. Reachable senders could still trigger KEM work. Sessions in one epoch share B’s ephemeral key, so forward secrecy depends on B erasing that key after the overlap with the next epoch. This proposal has yet to be verified.

### Should payload encryption be optional?

ADP encrypts application payloads. An authentication-only mode could use a MAC. Any choice signalled in `INIT` would need to remain bound to the authenticated transcript.
