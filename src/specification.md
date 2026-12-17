# Authenticated Datagram Protocol (ADP) Specification

## 1. Protocol Requirements and Trust Assumptions

ADP provides mutually authenticated UDP datagrams between initiator A and responder B. Each session binds both identities. Before creating per-peer state, B verifies [return routability](#return-routability) for A’s source IP address and UDP port. The [handshake](#3-handshake-sequence) favors simplicity, low cost under load and DoS resistance. Handshake payloads fit the 1,232-byte UDP budget at the IPv6 minimum MTU.

<a id="setup"></a>**Setup.** Each peer `X ∈ {A, B}` generates a static [ML-KEM-768](#2-cryptographic-suite-and-global-state) key pair `(pk_X, sk_X) ← KeyGen()` and computes its [identity hash](#2-cryptographic-suite-and-global-state) `id_X := SHA3-256(pk_X)` over the 1,184-byte encoding of `pk_X`. A obtains an authentic `pk_B` out of band.

<a id="app-id"></a>Both peers configure the same `App_ID`, a public, opaque 16-byte application and compatibility identifier (e.g., ASCII `com.acme.sync/v1`). Incompatible applications or versions MUST use distinct identifiers.

## 2. Cryptographic Suite and Global State

The ADP version 1 (`0x01`) handshake uses a fixed suite and carries no certificates. Peers MUST reject other versions.

| Operation | Algorithm | Parameters |
|---|---|---|
| Public-key operations | ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) | 1,184-byte public key, 1,088-byte ciphertext, 32-byte shared secret |
| Identity hash | SHA3-256 ([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)) | 32-byte digest |
| Key derivation and handshake MACs | KMAC256 ([SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final), [SP 800-108 Rev. 1, §4.4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf#page=19)) | Fixed 32-byte output with a distinct [customization string](#4-key-derivation) for each purpose. |
| Authenticated encryption (AEAD) | `AEAD_XChaCha20_Poly1305` ([draft-irtf-cfrg-xchacha-03, §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2)) | 32-byte key, random 24-byte nonce, 16-byte tag |

AEAD encryption is used to encrypt [`Cookie`](#cookie), [`DATA`](#data), [`PING`](#ping), and [`PONG`](#pong). [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)

Every five seconds, B starts a new epoch with `K_curr ← {0,1}²⁵⁶`. B seals cookies under `K_curr`, retains the preceding key as `K_prev`, and erases older keys. Each cookie remains valid for the rest of its epoch and the entire next epoch.

## 3. Handshake Sequence

The [wire formats](#6-packet-wire-formats-and-byte-layouts) cover [`INIT`](#init), [`CHALLENGE`](#challenge), [`AUTH`](#auth), and [`ACK`](#ack). The diagram also shows [key derivation](#4-key-derivation) and the first [keep-alive](#8-keep-alive).

[![A derives the session keys before AUTH. B derives them on receipt, verifies Client_MAC, and sends ACK followed by PING. B may send DATA immediately after sending ACK. A discards DATA until it verifies ACK, then may send DATA and answer PING.](handshake-sequence.svg)](handshake-sequence.svg)

## 4. Key Derivation

`INIT` carries [`App_ID`](#app-id), [`Target_Hint`](#init), [`Nonce_A`](#init), and `pk_A`. For [`CHALLENGE`](#challenge), B encapsulates to `pk_A` to obtain the shared secret `ss_A` and ciphertext `ct_A`. B derives the intermediate key `k` and seals it in [`Cookie`](#cookie).

```text
Label(purpose) := ASCII("ADP-") || ASCII(purpose) || 0x01
k := KMAC256(ss_A, App_ID || id_A || id_B || Nonce_A || ct_A, 256, Label("k"))
```

A derives `master` before sending [`AUTH`](#auth), using `(ss_B, ct_B) ← Encaps(pk_B)`. B derives it on receipt after recovering `k` from `Cookie` and `ss_B` from `ct_B`. Each peer uses its own configured `App_ID`.

<a id="sid"></a>From `master`, both peers derive the [traffic keys](#5-connection-state), the 16-byte session identifier `SID`, and `K_auth` for [`Client_MAC`](#client-mac) and [`Server_MAC`](#server-mac).

```text
master := KMAC256(k || ss_B, Cookie || App_ID || id_A || id_B || ct_B, 256, Label("master"))

K_A2B  := KMAC256(master, ε, 256, Label("a2b"))
K_B2A  := KMAC256(master, ε, 256, Label("b2a"))
K_auth := KMAC256(master, ε, 256, Label("auth"))
SID    := KMAC256(master, ε, 256, Label("sid"))[0..16]
```

## 5. Connection State

B accepts a session after verifying `Cookie` and `Client_MAC` in [`AUTH`](#auth). A accepts it after verifying [`ACK`](#ack). Each [`SID`](#sid) identifies an active session within the application.

<a id="canon-addr"></a>Both peers encode `verified_addr` as `canon_addr(ip, port)`, an 18-byte canonical socket address. The first 16 bytes hold the IPv6 address in network byte order. For IPv4, use the IPv4-mapped form (`::ffff:a.b.c.d`), consisting of ten zero bytes, two `0xff` bytes, and the four IPv4 address bytes in network order. The final two bytes hold the UDP port in big-endian order.

| Role | Peer identity | Verified endpoint (`verified_addr`) | Send key (`K_tx`) | Receive key (`K_rx`) |
|---|---|---|---|---|
| A | `id_B` | B’s expected endpoint, checked on `ACK` | `K_A2B` | `K_B2A` |
| B | `id_A` | A’s source endpoint, verified on `AUTH` | `K_B2A` | `K_A2B` |

In addition, an endpoint may also maintain an idle timer.

## 6. Packet Wire Formats and Byte Layouts

Each packet starts with a one-byte `Version` (`0x01`) and one-byte `Type`. Silently discard invalid lengths, unknown versions or types, failed FIPS 203 key checks, and invalid MACs or AEAD tags.

### Exact Byte-Offset Diagrams

Byte offsets start at zero in each packet or structure. The final offset is exclusive. Field widths are schematic.

<div id="init"></div>

[![INIT packet from A to B, 1,232 bytes. Fields in wire order: Version, Type, App_ID, Target_Hint, Nonce_A, pk_A.](packet-layouts/init.svg)](packet-layouts/init.svg)

A sets `Target_Hint := id_B[0..14]` and samples `Nonce_A ← {0,1}¹²⁸` for each `INIT`. The nonce MUST be unique among A’s pending attempts to that responder endpoint. B checks [`App_ID`](#app-id) byte for byte against its configured value, checks `Target_Hint` against its identity prefix, and validates `pk_A` under FIPS 203. B silently discards failures. On success, `id_A := SHA3-256(pk_A)`.

<div id="challenge"></div>

[![CHALLENGE packet from B to A, 1,210 bytes. Fields in wire order: Version, Type, Nonce_A, Cookie, ct_A.](packet-layouts/challenge.svg)](packet-layouts/challenge.svg)

B computes `(ss_A, ct_A) ← Encaps(pk_A)` and echoes `Nonce_A` verbatim from `INIT`.

**Performance note.** An optimized implementation can perform one ML-KEM-768 encapsulation in under 3 µs.

<a id="cookie"></a>The 104-byte `Cookie` encodes `Nonce_C (24 B) || Ciphertext_C (64 B) || Tag_C (16 B)`. B samples `Nonce_C ← {0,1}¹⁹²` and seals `id_A || k` under `K_curr` with `AAD := App_ID || canon_addr(src_ip, src_port)` using A’s [canonical source address](#canon-addr). B then erases `ss_A` and `k`.

Before decapsulation, A matches the source IP, UDP port, and echoed `Nonce_A` to a pending `INIT`. A silently discards unmatched challenges. On the first match, A computes `ss_A := Decaps(sk_A, ct_A)` and uses that attempt’s `App_ID` and `Nonce_A` to [derive `k`](#4-key-derivation).

<div id="auth"></div>

[![AUTH packet from A to B, 1,226 bytes. Fields in wire order: Version, Type, Cookie, ct_B, Client_MAC.](packet-layouts/auth.svg)](packet-layouts/auth.svg)

A computes `(ss_B, ct_B) ← Encaps(pk_B)` and [derives the session keys and identifier](#4-key-derivation). A sends `Cookie` verbatim with `ct_B` and `Client_MAC`, then erases `ss_A`, `k`, `ss_B`, and `master`.

<div id="client-mac"></div>

```text
Client_MAC := KMAC256(K_auth, Cookie || ct_B, 256, Label("cauth"))
```

B opens `Cookie` under `K_curr` or `K_prev` with `AAD := App_ID || canon_addr(src_ip, src_port)`, using its configured `App_ID` and the source of `AUTH`. If neither key verifies, B silently discards `AUTH`. Otherwise B recovers `(id_A, k)`, computes `ss_B := Decaps(sk_B, ct_B)`, and derives the session keys and `SID`. B verifies `Client_MAC` in constant time before accepting the session for this application and endpoint.

**Retries.** A sets a finite deadline for setup, including restarts. On expiry, A discards pending state and stops.

- **Awaiting `CHALLENGE`.** If `INIT` times out, A retires `Nonce_A`. Each retry uses a fresh `INIT`, a new nonce, and twice the preceding timeout. With no RTT estimate, the initial timeout is one second. [RFC 8085 §3.1.1](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.1)
- **Awaiting [`ACK`](#ack).** A may send `AUTH` only during the five seconds after sending `INIT`, the [minimum cookie lifetime](#2-cryptographic-suite-and-global-state). Within this window, A repeats `AUTH` byte for byte one and three seconds after the first `AUTH`. An identical `CHALLENGE` from the matched endpoint triggers an immediate retry without changing the schedule. A silently discards conflicting challenges. If the window closes without a verified `ACK`, A restarts with a fresh `INIT` and `Nonce_A`, subject to the setup deadline.
- **Duplicate `AUTH`.** B answers a valid duplicate for an accepted `SID` with `ACK`. For a retired `SID`, B silently discards duplicates for the rest of the [cookie’s validity](#return-routability).

<div id="ack"></div>

[![ACK packet from B to A, 68 bytes. Fields in wire order: Version, Type, Cookie_Prefix, Observed_Addr, Server_MAC.](packet-layouts/ack.svg)](packet-layouts/ack.svg)

<a id="cookie-prefix"></a>B sets `Cookie_Prefix := Cookie[0..16]` and <a id="observed-addr"></a>`Observed_Addr := canon_addr(src_ip, src_port)` using the [source address](#canon-addr) it observed on `AUTH`. B sends `ACK` to confirm the session, then erases its temporary handshake secrets.

A matches the source endpoint and `Cookie_Prefix` to its pending handshake and verifies `Server_MAC` in constant time with its derived `SID`. On success, A accepts the session for that application and responder, erases `K_auth`, and enables [`DATA`](#data).

<div id="server-mac"></div>

```text
Server_MAC := KMAC256(K_auth, Cookie_Prefix || Observed_Addr || SID, 256, Label("sack"))
```

<div id="data"></div>

[![Bidirectional DATA packet, 58 + L bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/data.svg)](packet-layouts/data.svg)

B may send `DATA` immediately after sending `ACK`. Until A verifies `ACK`, it silently discards any `DATA` for that `SID`. `L` is the ciphertext length in bytes. The [transport rules](#7-fire-and-forget-data-transport-and-session-lifecycle) define the nonce, ciphertext, and tag for all three session packet types.

<div id="ping"></div>

[![Bidirectional PING packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/ping.svg)](packet-layouts/ping.svg)

`PING` (`0x06`) challenges the peer on this `SID` as part of the [keep-alive](#8-keep-alive) exchange. The AEAD plaintext is a 16-byte `Token`.

<div id="pong"></div>

[![Bidirectional PONG packet, 74 bytes. Fields in wire order: Version, Type, SID, Nonce, Ciphertext, Tag.](packet-layouts/pong.svg)](packet-layouts/pong.svg)

`PONG` (`0x07`) echoes the decrypted `Token` from a valid `PING` on the same `SID`, sealed in the reverse direction.

## 7. Fire-and-Forget Data Transport and Session Lifecycle

For each `DATA`, `PING`, or `PONG` packet, the sender samples `Nonce ← {0,1}¹⁹²` and uses the header as associated data `AAD := 0x01 || Type || SID`. It seals the plaintext under `K_tx` with that nonce and AAD, then sends `AAD || Nonce || Ciphertext || Tag`.

ADP adds 58 bytes to each `DATA` payload. With base IP headers and a 1,500-byte MTU, the largest unfragmented plaintext is 1,414 bytes over IPv4 or 1,394 bytes over IPv6. At the 1,280-byte IPv6 minimum MTU, the limit is 1,174 bytes.

The receiver requires at least 58 bytes for `DATA` and exactly 74 bytes for `PING` or `PONG`. It checks that `SID` identifies an accepted session and that `canon_addr(src_ip, src_port) = verified_addr`, then verifies the AEAD tag under `K_rx` with the same AAD. If any check fails, the receiver silently discards the packet.

The receiver delivers only `DATA` plaintext to the application, including empty payloads. It handles `PING` and `PONG` as [keep-alives](#8-keep-alive). No session packet changes `verified_addr`.

<a id="session-lifetime"></a>A live session retains its `SID` and traffic keys while both endpoints remain stable. If a peer’s local IP address or UDP port changes, it retires all sessions bound to the old endpoint. To resume after a move or expiry, A starts a fresh handshake and verifies `ACK` before sending `DATA` on the new `SID`.

## 8. Keep-alive

Both peers start a probe round every 30 seconds on each active `SID`. Each round begins with a `PING` carrying a fresh `Token ← {0,1}¹²⁸`. The receiver echoes the token in `PONG`. If no matching reply arrives within 15 seconds, the sender retries once with the same token and a fresh nonce.

A round fails if no `PONG` matches the outstanding token and `SID` within 30 seconds of the first `PING`. Silently discard late or unmatched replies. Each peer retires the session after two consecutive failed rounds. A successful round resets the failure count.

**Handshake confirmation.** B sends its first `PING` immediately after its first `ACK`. A answers only after verifying `ACK`, so a matching `PONG` confirms receipt. B retires the session if this first round fails. A starts its first regular round 30 seconds after verifying `ACK`.

## 9. Security Properties Satisfied

- **Authentication and confidentiality.** The handshake MACs confirm both ML-KEM contributions. Passive confidentiality relies on ML-KEM-768, KMAC256, and the traffic cipher. NIST Category 3 describes the KEM parameter set. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- **Compromise of one static key.** Either static key reveals one KEM secret from a recorded handshake. If cookie keys and session state remain secret, deriving `master` or impersonating the other peer still requires the other KEM contribution.
- <a id="return-routability"></a>**Return routability.** If the sealing key remains secret, a valid `Cookie` confirms that B observed the same source IP address and UDP port on `INIT` and `AUTH`. Inferring return routability assumes an off-path adversary cannot observe the `CHALLENGE` sent to that endpoint. The cookie expires at the second epoch boundary after issuance, between five and ten seconds later.
- **Amplification.** Before verifying the cookie, B retains no per-peer state and performs one ML-KEM-768 encapsulation per `CHALLENGE`. The 1,210-byte `CHALLENGE` is smaller than the 1,232-byte `INIT`.
- **Session binding.** The key schedule binds both identities, `App_ID`, `Nonce_A`, both ciphertexts, and the cookie. Separate labels distinguish directions and MAC roles. The fixed version and suite prevent negotiation downgrades.
- **Session isolation.** Fresh handshake secrets separate traffic across sessions. The four handshake packets omit `SID`. Post-handshake `DATA`, `PING`, and `PONG` carry it.
- **Address reporting.** `Server_MAC` authenticates B’s view of A’s NAT mapping. A can detect an unexpected relay address if it knows its expected mapping.

## 10. Standard Security Properties Not Satisfied

- **Forward secrecy after both static keys are compromised.** Both private keys and a recorded handshake suffice to recover `ss_A`, `ss_B`, and past traffic keys on a classical computer. Privacy isn't required in Solana, so this isn't an issue.
- **Cookie-key compromise.** A compromised `K_curr` or `K_prev` permits initiator impersonation and bypasses return-routability checks at any responder accepting that key. Sessions admitted this way remain valid until retired. The key exposes `id_A` and `k` in recorded cookies sealed under it. Recovering an honest session’s traffic keys still requires `ss_B`.
- **Identity and traffic privacy.** `INIT` exposes `pk_A`, the responder hint, and `App_ID`. Packet sizes, timing, and IP/UDP addresses remain visible. This is not relevant in the Solana use case where cluster topology together with node identities is known.
- **Intra-session replay protection.** A valid `DATA` packet can be accepted repeatedly while its `SID` is active. This is by design to simplify protocol state and implementation.
- **Non-repudiation.** Either peer can construct a symmetric authentication transcript. A receiver cannot prove authorship to a third party. This isn't relevant for Solana.

## 11. Design Questions

### Should payload encryption be optional?

The current proposal encrypts its payload. It would be possible to just authenticate instead with a MAC. There could be some configuration options in the INIT packet which could be used to specify whether we want authentication or authentication and privacy.

### Can we hide A’s identity and provide forward secrecy?

In most protocols, the initiator sends application data first. In this proposed five-flight handshake, A could still send its first request **after two round trips**, as in [ADP v1](#3-handshake-sequence). The request itself would confirm the session key to B.

[![Five flights. A sends an ephemeral key. B returns a cookie and an encapsulation. A sends AUTH and its encrypted identity together. B returns an encrypted ACK. A confirms the key with DATA or PONG.](ephemeral-handshake.svg)](ephemeral-handshake.svg)

The diagram shows selected fields. Braces denote authenticated encryption. The three encapsulations follow the order in [KEM-based EDHOC, Figure 1](https://datatracker.ietf.org/doc/html/draft-ietf-lake-authkem-edhoc-01#figure-1).

1. **`INIT`.** A sends a fresh ephemeral ML-KEM-768 public key `epk_A` in place of `pk_A`.
2. **`CHALLENGE`.** B encapsulates to `epk_A`, obtaining `ss_E` and `ct_E`. B seals a key derived from `ss_E` and a transcript hash in the [cookie](#cookie), retaining no per-peer state.
3. **`AUTH` and `IDENTITY`.** A decapsulates `ct_E` and encapsulates to the trusted `pk_B`, obtaining `ss_B` and `ct_B`. B validates the returned cookie before retaining state and decapsulating `ct_B`. Both peers derive separate keys from the ephemeral and responder contributions for the `AUTH` MAC and for encrypting `IDENTITY` and `ACK`.
4. **`ACK`.** B decrypts `pk_A` and encapsulates to it, obtaining `ss_A` and `ct_A`. A decrypts `ACK` and decapsulates `ct_A`. Both peers derive the session keys from all three secrets and the transcript. A verifies `Server_MAC`.
5. **`DATA` or `PONG`.** A sends its first request or, if idle, echoes the `Token` from `ACK` in a `PONG`. B authenticates A by verifying the packet’s tag under the final traffic key and can reply immediately.

**Why five flights?** Splitting flight 3 into two datagrams keeps each within 1,232 bytes. Even with a larger MTU, B learns `pk_A` only in flight 3, challenges A in flight 4 and verifies A’s response in flight 5. Applications in which B sends first would wait one extra round trip.

**Initiator identity privacy.** Encrypting `pk_A` under a key derived from both `ss_E` and `ss_B` would hide it from passive observers and from an active impostor lacking `sk_B`. IP addresses, `App_ID`, and `Target_Hint` remain visible.

**Post-quantum forward secrecy.** Once both peers erase the ephemeral secrets and B erases the [cookie sealing key](#2-cryptographic-suite-and-global-state), even an observer who later obtains both static private keys would lack `ss_E`. The observer could neither decrypt recorded traffic nor link the recorded handshake to `pk_A` through its cryptographic fields.

**Usefulness for Solana**: In the case of Solana privacy nor forward secrecy is a major issue. However, if we can create a protocol that has additional security guarantees for free, then the features are worth taking. In this case it does cost an extra packet and some additional cryptographic work.
