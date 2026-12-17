# Authenticated Datagram Protocol (ADP) Specification

## 1. Protocol Requirements and Trust Assumptions

ADP aims to give Solana validators a simple, low-latency way to exchange UDP datagrams with post-quantum authentication.

1. **Handshake.** Initiator A and responder B must use post-quantum cryptography to authenticate each other and establish traffic keys.
2. **Datagram authentication.** Each accepted UDP application datagram must authenticate its sender and bind its payload to the intended receiver.
3. **Admission.** B MUST retain no per-attempt or per-peer handshake state until it verifies A’s source IP and UDP port and authenticates A. Both checks complete on [`AUTH`](#auth) in flight three, so changing IPv6 addresses cannot bypass per-validator limits.
4. **Packet size.** Each [handshake](#3-handshake-sequence) datagram must fit within 1,232 UDP payload bytes at the IPv6 minimum MTU.
5. **Latency.** After two round trips, A must be able to send 1,174 application bytes in one [`DATA`](#data) packet in flight five.

<a id="setup"></a>**Trust assumption.** Before setup, both peers know and trust the bindings between validator identities and static ADP public keys recorded in on-chain vote accounts.

**Validator keys.** Each validator `X` generates a static [ML-KEM-768](#2-cryptographic-suite-and-global-state) key pair `(pk_X, sk_X) ← KeyGen₇₆₈()` for authentication. Neither peer transmits its static key.

<a id="app-id"></a>**Application identity.** Both peers use the same public, opaque 16-byte `App_ID`. Incompatible applications or versions MUST use distinct identifiers.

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

## 4. Key Derivation

`ε` denotes the empty string. Packet names in equations denote complete UDP payloads. `Seal` returns the ciphertext followed by its tag. All random samples are independent. KEM subscripts identify the ML-KEM parameter set.

Request exactly `ℓ` bits from KMAC256. Split each multi-field output into [disjoint byte ranges](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf#page=23) in the order shown.

```text
D(label, key, msg, ℓ = 256) := KMAC256(key, msg, ℓ, "ADP-" || label || 0x01)
```

**Reference protection.** A seals the reference once per attempt. `K_ref` and `K_ch` are 32 bytes each. `Nonce_ref` is 24 bytes and `ZeroPad` is 78 zero bytes.

```text
(ss_B, ct_B)               ← Encaps₇₆₈(pk_B)
K_ref || Nonce_ref || K_ch := D("initial", ss_B, ε, 704)
Nonce_A                    ← {0,1}¹²⁸
AAD_R                      := 0x01 || 0x01 || Target_Hint || Nonce_A || ct_B || ZeroPad
INIT                       := AAD_R || Seal(K_ref, Nonce_ref, AAD_R, Identity_Ref)
```

**Stateless challenge.** B decapsulates `ct_B` with `sk_B` and resolves the decrypted reference to exactly one `pk_A`. `Observed_Addr` is the [canonical source address](#canon-addr) of `INIT`.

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

Both peers form `AAD_CH` locally from the 90-byte header and the complete `INIT`. The cookie and challenge use `Nonce_C` under independent keys. B erases `k`, `ss_A` and `ss_B` after sending `CHALLENGE` and recovers `k` from the returned [cookie](#cookie).

**Client authentication.** A opens [`CHALLENGE`](#challenge) before decapsulating `ct_A` with `sk_A` and deriving `k`. Each peer hashes the 890-byte `AUTH_Header` once.

```text
(epk_A, esk_A) ← KeyGen₅₁₂()
AUTH_Header    := 0x01 || 0x03 || Cookie || epk_A
H_auth         := H(AUTH_Header)
Client_MAC     := D("client", k, H_auth || App_ID || id_A || id_B)
AUTH           := AUTH_Header || Client_MAC
```

**Ephemeral exchange.** B encapsulates once after verifying [`AUTH`](#auth). A recovers `ss_E := Decaps₅₁₂(esk_A, ct_E)` from [`ACK`](#ack).

```text
(ss_E, ct_E)  ← Encaps₅₁₂(epk_A)
Cookie_Prefix := Cookie[0..16]
ACK_Header    := 0x01 || 0x04 || Cookie_Prefix || ct_E
```

**Session keys and server authentication.** `ACK_Header` is 786 bytes. Each traffic key is 32 bytes. `SID` and the initial [confirmation token](#confirmation) are 16 bytes each.

```text
T_final                        := H(H_auth || Client_MAC || ACK_Header)
master                         := D("master", k || ss_E, T_final)
K_A2B || K_B2A || SID || Token := D("traffic", master, ε, 768)
Server_MAC                     := D("server", master, T_final || SID)
ACK                            := ACK_Header || Server_MAC
```

Erase transient secrets after their last use, including on failure or timeout. A retains `esk_A` across [`AUTH` retries](#retries) until it verifies `ACK` or abandons the attempt. B erases `ss_E` after deriving `master`.

## 5. Connection State

<a id="sid"></a>**Admission (flight three).** The cookie verifies the source IP and port. `Client_MAC` authenticates A and binds `epk_A` to this attempt. Only after both checks and validation of `epk_A` may B charge A’s quota, cache a reply or allocate a session. B creates at most one pending session per cookie, indexed by the 16-byte `SID`. It MUST reject a collision with any live or pending session.

<a id="canon-addr"></a>**Canonical address.** Both peers encode `verified_addr` as 18 bytes in network byte order.

```text
canon_addr(ip, port) := IPv6(ip) || uint16_be(port)
IPv6(a.b.c.d)        := ::ffff:a.b.c.d
```

| Role | Peer identity | Verified endpoint (`verified_addr`) | Send key (`K_tx`) | Receive key (`K_rx`) |
|---|---|---|---|---|
| A | `id_B` | B’s expected endpoint, checked on `ACK` | `K_A2B` | `K_B2A` |
| B | `id_A` | A’s source endpoint, verified on `AUTH` | `K_B2A` | `K_A2B` |

<a id="confirmation"></a>**Key confirmation (flight five).** After verifying `ACK`, A immediately sends [`DATA`](#data) or, if idle, a [`PONG`](#pong) carrying the derived `Token`. Until [confirmation or timeout](#8-keep-alive), B sends no application data and accepts only valid `DATA` or a matching `PONG` from the verified endpoint. The first such packet activates the session. B delivers a confirming `DATA` payload immediately, even if empty.

## 6. Packet Wire Formats and Byte Layouts

Each packet starts with `0x01 || Type`. Check version, type and length before processing. Apply the FIPS 203 checks to all ML-KEM public keys. Compare MACs in constant time. Silently discard packets that fail any check. Offsets start at zero and the final offset is exclusive. Field widths are schematic.

<div id="init"></div>

[![INIT from A to B, 1,232 bytes. Target_Hint, Nonce_A, ct_B, padding and encrypted reference.](packet-layouts/init.svg)](packet-layouts/init.svg)

B checks `Target_Hint` and the zero padding before decapsulating `ct_B`. The decrypted reference must match exactly one validator and public key.

<div id="challenge"></div>

[![CHALLENGE from B to A, 1,212 bytes. Cookie and encrypted ct_A and Observed_Addr.](packet-layouts/challenge.svg)](packet-layouts/challenge.svg)

<a id="cookie"></a>B returns an address-bound cookie and challenges A’s registered key. <a id="observed-addr"></a>A checks B’s endpoint before opening `CHALLENGE` and reading `Observed_Addr`.

<div id="auth"></div>

[![AUTH from A to B, 922 bytes. Cookie, epk_A and Client_MAC.](packet-layouts/auth.svg)](packet-layouts/auth.svg)

A returns the cookie unchanged. B reconstructs `AAD_C` using the source of `AUTH` and opens the cookie with `K_curr` or, on failure, `K_prev`. Before [admission](#sid) or encapsulation, B resolves the reference to a unique key, verifies `Client_MAC` and validates `epk_A`.

<div id="ack"></div>

[![ACK from B to A, 818 bytes. Cookie_Prefix, ct_E and Server_MAC.](packet-layouts/ack.svg)](packet-layouts/ack.svg)

<a id="cookie-prefix"></a>A matches the source endpoint and `Cookie_Prefix` to its attempt before decapsulating `ct_E`. A accepts B only after verifying `Server_MAC`.

<a id="retries"></a>**Retries.** A sets a finite setup deadline. On expiry it discards pending state and stops.

- **Awaiting `CHALLENGE`.** On timeout A starts a fresh `INIT` with new randomness, doubling the timeout. Without an RTT estimate the initial timeout is one second. [RFC 8085 §3.1.1](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.1)
- **Awaiting `ACK`.** A may send `AUTH` only within five seconds of sending `INIT`. It retransmits identical bytes, including the same `epk_A`, one and three seconds after the first `AUTH` within this window. An identical `CHALLENGE` triggers an immediate repeat. A ignores conflicting challenges and starts a fresh attempt when the window closes.
- **Duplicate `AUTH`.** While the cookie is valid, B answers an exact duplicate from the same endpoint with the original `ACK` for a pending or active session. It preserves `ct_E`, `Token`, `SID` and the confirmation deadline. It rejects conflicting uses of a consumed cookie and duplicates for retired sessions.

<div id="data"></div>

[![Bidirectional DATA packet, 58 + L bytes. Version, Type, SID, Nonce, Ciphertext and Tag.](packet-layouts/data.svg)](packet-layouts/data.svg)

`DATA` carries one [application datagram](#7-fire-and-forget-data-transport-and-session-lifecycle) of `L` bytes.

<div id="ping"></div>

[![Bidirectional PING packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/ping.svg)](packet-layouts/ping.svg)

`PING` carries the [keep-alive](#8-keep-alive) challenge `Token`.

<div id="pong"></div>

[![Bidirectional PONG packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/pong.svg)](packet-layouts/pong.svg)

On an active session, answer each valid `PING` with a `PONG` echoing its `Token` on the same `SID`. See also [key confirmation](#confirmation).

## 7. Fire-and-Forget Data Transport and Session Lifecycle

The sender constructs each `DATA`, `PING` or `PONG` packet with a fresh nonce.

```text
Nonce  ← {0,1}¹⁹²
AAD    := 0x01 || Type || SID
Packet := AAD || Nonce || Seal(K_tx, Nonce, AAD, plaintext)
```

ADP adds 58 bytes to each `DATA` payload. With base IP headers and a 1,500-byte MTU, the largest unfragmented plaintext is 1,414 bytes over IPv4 or 1,394 bytes over IPv6. At the 1,280-byte IPv6 minimum MTU, the limit is 1,174 bytes.

The receiver requires at least 58 bytes for `DATA` and exactly 74 bytes for `PING` or `PONG`. It checks that `SID` identifies a pending or active session and that `canon_addr(src_ip, src_port) = verified_addr`, then verifies the AEAD tag under `K_rx` with the same AAD. If any check fails, the receiver silently discards the packet.

For pending sessions, apply the [key confirmation rules](#confirmation). Active sessions deliver `DATA`, including empty payloads, and process [keep-alives](#8-keep-alive). ADP never retransmits application data. Session packets never change `verified_addr`.

<a id="session-lifetime"></a>A live session retains its `SID` and traffic keys while both endpoints remain stable. If a peer’s local IP address or UDP port changes, it retires all sessions bound to the old endpoint. To resume after a move or expiry, A starts a fresh handshake and verifies `ACK` before sending `DATA` on the new `SID`.

## 8. Keep-alive

**Pending sessions.** B measures both deadlines from its first `ACK`. At 15 seconds, B sends a [`PING`](#ping) with the [derived token](#4-key-derivation) if [confirmation](#confirmation) is pending. At 30 seconds, B retires the session if still unconfirmed.

**Regular rounds.** Each peer sends a `PING` with a fresh `Token ← {0,1}¹²⁸` every 30 seconds, measured from `ACK` verification at A and key confirmation at B. After 15 seconds without a matching [`PONG`](#pong), the sender retries once with the same token and a fresh nonce.

A round fails if no `PONG` matches the outstanding token and `SID` within 30 seconds of the first `PING`. Silently discard late or unmatched replies. Each peer retires the session after two consecutive failed regular rounds. A successful round resets the failure count.

## 9. Security Properties Satisfied

- **Mutual authentication.** Given authentic [vote-account bindings](#setup) and secret cookie keys, `Client_MAC` proves A’s possession of `sk_A` and binds `epk_A` to A. `Server_MAC` authenticates B and confirms the session keys. The fifth flight confirms the same keys to B.
- <a id="forward-secrecy"></a>**Post-quantum traffic forward secrecy.** For a passively recorded honest exchange, later disclosure of both static private keys exposes `k`. Recovering the traffic keys still requires `ss_E`. Once the peers erase the ephemeral secrets, this protection relies on ML-KEM-512 ([NIST Category 1](https://www.rfc-editor.org/rfc/rfc9936.html#appendix-B)).
- <a id="return-routability"></a>**Return routability.** The cookie binds `INIT` and `AUTH` to the same observed source IP and UDP port for five to ten seconds. This assumes an off-path adversary cannot observe the challenge.
- **Amplification.** Each handshake response is smaller than its request.
- **Session binding.** The key schedule binds both identities, `App_ID`, the encrypted reference, all three KEM ciphertexts, the ephemeral public key, cookie and observed endpoint. Directional keys separate traffic. Only flight five and subsequent packets carry `SID`.
- **Address reporting.** `CHALLENGE` authenticates B’s view of A’s NAT mapping. A can detect an unexpected relay address if it knows its expected mapping.

## 10. Standard Security Properties Not Satisfied

- **Identity and traffic privacy.** ADP hides `Identity_Ref` from passive observers who lack both `sk_B` and the corresponding cookie key. Later disclosure of `sk_B` reveals recorded references and observed addresses. Observers can test candidate `App_ID` and `pk_B` pairs against `Target_Hint`. IP addresses, ports, packet sizes and timing remain visible and may identify A.
- **Cookie-key compromise.** Disclosure of `K_curr` or `K_prev` exposes `Identity_Ref` and `k` in cookies sealed with that key. While B accepts the key, an attacker can forge `AUTH` for any validator and source address by choosing `k`. An attacker who observes A’s `AUTH` can also use the recovered `k` to forge `ACK`. Decrypting recorded traffic from honest exchanges still requires `ss_E`.
- **CPU exhaustion.** A valid `INIT` can cost B one ML-KEM-768 decapsulation and one ML-KEM-768 encapsulation before address verification. Identity quotas apply only after authentication.
- **Intra-session replay protection.** A valid `DATA` packet can be accepted repeatedly while its `SID` is active. This includes the datagram that confirmed A’s key.

## 11. Design Rationale

**Two round trips.** B verifies A’s address and identity together in flight three so A can send [`DATA`](#data) in flight five. An extra round trip would let B verify the source IP and UDP port with a [stateless cookie](https://www.rfc-editor.org/rfc/rfc9147.html#section-5.1) before performing any KEM operation.

**Ephemeral KEM.** ADP version 1 adds [forward secrecy](#forward-secrecy) without an extra round trip or a smaller fifth-flight payload. A’s fresh ML-KEM-512 public key fits in [`AUTH`](#auth) and the ciphertext fits in [`ACK`](#ack). ML-KEM-768 would increase `AUTH` to 1,306 bytes.

**Cookie rotation.** With [five-second key rotation](#2-cryptographic-suite-and-global-state), cookies expire after five to ten seconds without carrying a timestamp.

**Payload encryption.** A MAC alone could satisfy the datagram authentication requirement. ADP version 1 uses authenticated encryption to provide confidentiality as well. Supporting both modes would require binding the mode selection to the authenticated transcript.
