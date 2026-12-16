# Authenticated Datagram Protocol (ADP) Specification

## 1. Protocol Requirements and Trust Assumptions

ADP provides mutually authenticated UDP datagrams between initiator A and responder B. Each [session](#4-connection-state) binds both [identities](#setup). Before creating per-peer state, B verifies a [cookie](#cookie) bound to A’s source IP address and UDP port. The [handshake](#3-handshake-sequence) favors simplicity and low cost under load. Handshake payloads fit the 1,232-byte UDP budget at the IPv6 minimum MTU.

<a id="setup"></a>**Setup.** Each peer `X ∈ {A, B}` generates a static [ML-KEM-768](#2-cryptographic-suite-and-global-state) key pair `(pk_X, sk_X) ← KeyGen()` and computes its [identity hash](#2-cryptographic-suite-and-global-state) `id_X := SHA3-256(pk_X)` over the 1,184-byte encoding of `pk_X`. A obtains an authentic `pk_B` out of band.

## 2. Cryptographic Suite and Global State

The ADP version 1 (`0x01`) handshake uses a fixed suite and carries no certificates. Peers MUST reject other versions.

| Operation | Algorithm | Parameters |
|---|---|---|
| Public-key operations | ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) | 1,184-byte public key, 1,088-byte ciphertext, 32-byte shared secret |
| Identity hash | SHA3-256 ([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)) | 32-byte digest |
| Key derivation and handshake MACs | KMAC256 ([SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final), [SP 800-108 Rev. 1, §4.4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf#page=19)) | Fixed 32-byte output with a distinct [customization string](#key-derivation) for each purpose. |
| Authenticated encryption (AEAD) | `AEAD_XChaCha20_Poly1305` ([draft-irtf-cfrg-xchacha-03, §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2)) | 32-byte key, random 24-byte nonce, 16-byte tag |

Peers MUST use this AEAD for [`Cookie`](#cookie), [`DATA`](#data), [`PING`](#ping), and [`PONG`](#pong). For key `K`, split the wire nonce as `P || S` (16 and 8 bytes). Apply `AEAD_CHACHA20_POLY1305` with key `HChaCha20(K, P)`, nonce `0x00000000 || S`, and the associated data (AAD) specified for [cookies](#challenge) or [session packets](#6-fire-and-forget-data-transport-and-session-lifecycle). Append the full 16-byte tag to the ciphertext. [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)

Every `N` seconds (e.g., `N = 5`), B starts a new epoch with `K_curr ← {0,1}²⁵⁶`. B seals cookies under `K_curr`, retains the preceding key as `K_prev`, and erases older keys.

## 3. Handshake Sequence

The [wire formats](#5-packet-wire-formats-and-byte-layouts) and [field definitions](#detailed-field-definitions) cover [`INIT`](#init), [`CHALLENGE`](#challenge), [`AUTH`](#auth), and [`ACK`](#ack). The diagram also shows [key derivation](#key-derivation) and the first [keep-alive](#keep-alive).

[![A derives the session keys before AUTH. B derives them on receipt, verifies Client_MAC, and sends ACK followed by PING. B may send DATA immediately after sending ACK. A discards DATA until it verifies ACK, then may send DATA and answer PING.](handshake-sequence.svg)](handshake-sequence.svg)

### Key Derivation

`INIT` carries [`App_ID`](#app-id), [`Target_Hint`](#init), [`Nonce_A`](#init), and `pk_A`. For [`CHALLENGE`](#challenge), B encapsulates to `pk_A` to obtain the shared secret `ss_A` and ciphertext `ct_A`. B derives the intermediate key `k` and seals it in [`Cookie`](#cookie).

```text
Label(purpose) := ASCII("ADP-") || ASCII(purpose) || 0x01
k := KMAC256(ss_A, App_ID || id_A || id_B || Nonce_A || ct_A, 256, Label("k"))
```

A derives `master` before sending [`AUTH`](#auth), using `(ss_B, ct_B) ← Encaps(pk_B)`. B derives it on receipt after recovering `k` from `Cookie` and `ss_B` from `ct_B`. Each peer uses its own configured `App_ID`.

From `master`, both peers derive the [traffic keys](#4-connection-state), the session identifier [`SID`](#sid), and `K_auth` for [`Client_MAC`](#client-mac) and [`Server_MAC`](#server-mac).

```text
master := KMAC256(k || ss_B, Cookie || App_ID || id_A || id_B || ct_B, 256, Label("master"))

K_A2B  := KMAC256(master, ε, 256, Label("a2b"))
K_B2A  := KMAC256(master, ε, 256, Label("b2a"))
K_auth := KMAC256(master, ε, 256, Label("auth"))
SID    := KMAC256(master, ε, 256, Label("sid"))[0..16]
```

## 4. Connection State

B accepts a session after verifying `Cookie` and `Client_MAC` in [`AUTH`](#auth). A accepts it after verifying [`ACK`](#ack). Each [`SID`](#sid) identifies an active session within the application. Both roles use [canonical socket addresses](#canon-addr).

| Role | Peer identity | Verified endpoint (`verified_addr`) | Send key (`K_tx`) | Receive key (`K_rx`) |
|---|---|---|---|---|
| A | `id_B` | B’s expected endpoint, checked on `ACK` | `K_A2B` | `K_B2A` |
| B | `id_A` | A’s source endpoint, verified on `AUTH` | `K_B2A` | `K_A2B` |

Each peer erases its temporary secrets on handshake completion and its traffic keys on [session retirement](#session-lifetime). Endpoints may enforce an idle timeout or a maximum session lifetime. Only [`DATA`](#data) counts as activity for idle expiry. Retire active sessions and pending handshakes before changing the endpoint’s [`App_ID`](#app-id).

## 5. Packet Wire Formats and Byte Layouts

Each packet starts with a one-byte `Version` (`0x01`) and one-byte `Type`. Silently discard invalid lengths, unknown versions or types, failed FIPS 203 key checks, and invalid MACs or AEAD tags.

### Exact Byte-Offset Diagrams

Byte offsets start at zero in each packet or structure. The final offset is exclusive. Field widths are schematic.

<div id="init"></div>

[![INIT packet from A to B, 1,232 bytes. Fields in wire order: Version, Type, App_ID, Target_Hint, Nonce_A, pk_A.](packet-layouts/init.svg)](packet-layouts/init.svg)

A sets `Target_Hint := id_B[0..14]` and samples `Nonce_A ← {0,1}¹²⁸` for each `INIT`. The nonce MUST be unique among A’s pending attempts to that responder endpoint. B checks its configured [`App_ID`](#app-id) and identity prefix against the packet and validates `pk_A` under FIPS 203. B silently discards failures. On success, `id_A := SHA3-256(pk_A)`.

<div id="challenge"></div>

[![CHALLENGE packet from B to A, 1,210 bytes. Fields in wire order: Version, Type, Nonce_A, Cookie, ct_A.](packet-layouts/challenge.svg)](packet-layouts/challenge.svg)

B computes `(ss_A, ct_A) ← Encaps(pk_A)` and echoes `Nonce_A` verbatim from `INIT`.

**Performance note.** An optimized implementation can perform one ML-KEM-768 encapsulation in under 3 µs.

B samples `Nonce_C ← {0,1}¹⁹²` and seals `id_A || k` in [`Cookie`](#cookie) under `K_curr` with `AAD := App_ID || canon_addr(src_ip, src_port)` using A’s [canonical source address](#canon-addr). B then erases `ss_A` and `k`. Carrying `k` lets B resume from [`AUTH`](#auth) alone. Recomputing it from `ss_A` would require `Nonce_A` and `ct_A` from earlier flights. Carrying both secrets would grow `AUTH` to 1,258 bytes.

Before decapsulation, A matches the source IP, UDP port, and echoed `Nonce_A` to a pending `INIT`. A silently discards unmatched challenges. On the first match, A computes `ss_A := Decaps(sk_A, ct_A)` and uses that attempt’s `App_ID` and `Nonce_A` to [derive `k`](#key-derivation).

<div id="auth"></div>

[![AUTH packet from A to B, 1,226 bytes. Fields in wire order: Version, Type, Cookie, ct_B, Client_MAC.](packet-layouts/auth.svg)](packet-layouts/auth.svg)

A computes `(ss_B, ct_B) ← Encaps(pk_B)` and [derives the session keys and identifier](#key-derivation). A sends `Cookie` verbatim with `ct_B` and `Client_MAC`, then erases `ss_A`, `k`, `ss_B`, and `master`.

<div id="client-mac"></div>

```text
Client_MAC := KMAC256(K_auth, Cookie || ct_B, 256, Label("cauth"))
```

B opens `Cookie` under `K_curr` or `K_prev` with `AAD := App_ID || canon_addr(src_ip, src_port)`, using its configured `App_ID` and the source of `AUTH`. If neither key verifies, B silently discards `AUTH`. Otherwise B recovers `(id_A, k)`, computes `ss_B := Decaps(sk_B, ct_B)`, and derives the session keys and `SID`. B verifies `Client_MAC` in constant time before accepting the session for this application and endpoint.

**Retries.** A sets a finite deadline for setup, including restarts. On expiry, A discards pending state and stops.

- **Awaiting `CHALLENGE`.** If `INIT` times out, A retires `Nonce_A`. Each retry uses a fresh `INIT`, a new nonce, and twice the preceding timeout. With no RTT estimate, the initial timeout is one second. [RFC 8085 §3.1.1](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.1)
- **Awaiting [`ACK`](#ack).** A starts a one-second timer when it sends `AUTH`. On each timeout, A retransmits `AUTH` byte for byte and doubles the timeout. An identical `CHALLENGE` from the matched endpoint triggers an immediate retransmission without resetting the timer. A silently discards conflicting challenges. Without a verified `ACK` within ten seconds of the first matching `CHALLENGE`, A abandons the attempt and may restart with a fresh `INIT`.
- **Duplicate `AUTH`.** B answers a valid duplicate for an accepted `SID` with `ACK`. For a retired `SID`, B silently discards duplicates for the rest of the [cookie’s validity](#return-routability).

<div id="ack"></div>

[![ACK packet from B to A, 68 bytes. Fields in wire order: Version, Type, Cookie_Prefix, Observed_Addr, Server_MAC.](packet-layouts/ack.svg)](packet-layouts/ack.svg)

B sends `ACK` to confirm the session and report A’s endpoint in [`Observed_Addr`](#observed-addr), then erases its temporary handshake secrets. A matches the source endpoint and [`Cookie_Prefix`](#cookie-prefix) to its pending handshake and verifies `Server_MAC` in constant time with its derived `SID`. On success, A accepts the session for that application and responder, erases `K_auth`, and enables [`DATA`](#data).

<div id="server-mac"></div>

```text
Server_MAC := KMAC256(K_auth, Cookie_Prefix || Observed_Addr || SID, 256, Label("sack"))
```

<a id="canon-addr"></a>`canon_addr(ip, port)` encodes a 16-byte IPv6 address followed by a two-byte big-endian UDP port. For IPv4, use ten zero bytes, two `0xff` bytes, and the four network-order address bytes.

<div id="data"></div>

[![Bidirectional DATA packet, 58 + L bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/data.svg)](packet-layouts/data.svg)

B may send `DATA` immediately after sending `ACK`. Until A verifies `ACK`, it silently discards any `DATA` for that `SID`. `L` is the ciphertext length in bytes. The [transport rules](#6-fire-and-forget-data-transport-and-session-lifecycle) define the nonce, ciphertext, and tag for all three session packet types.

<div id="ping"></div>

[![Bidirectional PING packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/ping.svg)](packet-layouts/ping.svg)

`PING` (`0x06`) challenges the peer on this `SID` as part of the [keep-alive](#keep-alive) exchange. The AEAD plaintext is a 16-byte `Token`.

<div id="pong"></div>

[![Bidirectional PONG packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/pong.svg)](packet-layouts/pong.svg)

`PONG` (`0x07`) echoes the decrypted `Token` from a valid `PING` on the same `SID`, sealed in the reverse direction.

### Detailed Field Definitions

- <a id="app-id"></a>**`App_ID`** is a public, opaque 16-byte application and compatibility identifier (e.g., ASCII `com.acme.sync/v1`). Match the configured value byte for byte. Incompatible applications or versions MUST use distinct identifiers.
- <a id="cookie"></a>**`Cookie`** is B’s address-bound token. It encodes `Nonce_C (24 B) || Ciphertext_C (64 B) || Tag_C (16 B)`, totaling 104 bytes.
- <a id="cookie-prefix"></a>**`Cookie_Prefix`** is `Cookie[0..16]`.
- <a id="observed-addr"></a>**`Observed_Addr`** is `canon_addr(src_ip, src_port)` for `AUTH`.
- <a id="sid"></a>**`SID`** is the 16-byte session identifier derived from `master`.

## 6. Fire-and-Forget Data Transport and Session Lifecycle

- **Send.** For each `DATA`, `PING`, or `PONG`, sample `Nonce ← {0,1}¹⁹²` and set `AAD := 0x01 || Type || SID`. Seal the plaintext under `K_tx` with that nonce and AAD. Send `AAD || Nonce || Ciphertext || Tag`.
- **Receive.** Require at least 58 bytes for `DATA` and exactly 74 for `PING` or `PONG`. Require an accepted `SID`, `canon_addr(src_ip, src_port) = verified_addr`, and a valid AEAD tag under `K_rx` with the same AAD. Silently discard failures. Deliver only `DATA` plaintext, including empty payloads. All three types preserve `verified_addr`.
- **Payload limits.** With base IP headers and a 1,500-byte MTU, unfragmented plaintext is at most 1,414 bytes over IPv4 or 1,394 over IPv6. At the 1,280-byte IPv6 minimum MTU, the limit is 1,174 bytes.
- <a id="session-lifetime"></a>**Session lifetime and mobility.** A live session keeps its `SID` and traffic keys while both endpoints are stable. On a local IP or port change, retire sessions bound to the old endpoint. To resume after a move or expiry, A starts a fresh handshake and verifies `ACK` before sending `DATA` on the new `SID`.

### Keep-alive

Both peers send a `PING` every 30 seconds on each current `SID`, with a fresh `Token ← {0,1}¹²⁸`. The receiver echoes the token in `PONG`. Silently discard replies that fail to match the outstanding token and `SID`. Retry an unanswered probe once at 15 seconds with the same token. At 30 seconds from the original `PING`, retire the session if still unanswered.

**Lost handshake ACK.** B sends its first `PING` immediately after its first `ACK`. A answers only after verifying `ACK`, so a matching `PONG` confirms receipt. If every `ACK` is lost, B’s first probe times out.

## 7. Security Properties Satisfied

- **Authentication and confidentiality.** The handshake MACs confirm both ML-KEM contributions. Passive confidentiality relies on ML-KEM-768, KMAC256, and the traffic cipher. NIST Category 3 describes the KEM parameter set. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- **Compromise of one static key.** Either static key reveals one KEM secret from a recorded handshake. If cookie keys and session state remain secret, deriving `master` or impersonating the other peer still requires the other KEM contribution.
- <a id="return-routability"></a>**Return routability.** If the sealing key remains secret, a valid `Cookie` confirms that B observed the same source IP address and UDP port on `INIT` and `AUTH`. Inferring return routability assumes an off-path adversary cannot observe the `CHALLENGE` sent to that endpoint. The cookie expires at the second epoch boundary after issuance, within `2N` seconds (10 s for `N = 5`).
- **Amplification.** Before verifying the cookie, B retains no per-peer state and performs one ML-KEM-768 encapsulation per `CHALLENGE`. The 1,210-byte `CHALLENGE` is smaller than the 1,232-byte `INIT`.
- **Session binding.** The key schedule binds both identities, `App_ID`, `Nonce_A`, both ciphertexts, and the cookie. Separate labels distinguish directions and MAC roles. The fixed version and suite prevent negotiation downgrades.
- **Session isolation.** Fresh handshake secrets separate traffic across sessions. The four handshake packets omit `SID`. Post-handshake `DATA`, `PING`, and `PONG` carry it.
- **Address reporting.** `Server_MAC` authenticates B’s view of A’s NAT mapping. A can detect an unexpected relay address if it knows its expected mapping.

## 8. Standard Security Properties Not Satisfied

- **Forward secrecy after both static keys are compromised.** Both private keys and a recorded handshake suffice to recover `ss_A`, `ss_B`, and past traffic keys on a classical computer.
- **Cookie-key compromise.** A compromised `K_curr` or `K_prev` permits initiator impersonation and bypasses return-routability checks at any responder accepting that key. Sessions admitted this way remain valid until retired. The key exposes `id_A` and `k` in recorded cookies sealed under it. Recovering an honest session’s traffic keys still requires `ss_B`.
- **Identity and traffic privacy.** `INIT` exposes `pk_A`, the responder hint, and `App_ID`. Packet sizes, timing, and IP/UDP addresses remain visible.
- **Intra-session replay protection.** A valid `DATA` packet can be accepted repeatedly while its `SID` is active.
- **Non-repudiation.** Either peer can construct a symmetric authentication transcript. A receiver cannot prove authorship to a third party.
- **Delivery guarantees.** UDP data may be lost, duplicated, or reordered. Keep-alives test peer reachability. ADP provides no per-datagram loss detection, application retransmission, flow control, or congestion control.
