# Symbolic verification of ADP v1

The [handshake theory](adp.spthy) checks the [four flights](../src/specification.md#3-handshake-sequence). The [transport theory](transport.spthy) adds [DATA](data.inc) to the [same handshake rules](handshake.inc). B enables traffic when it validates `AUTH`. A enables traffic when it verifies `ACK`.

The [probe theory](probes.spthy) checks [keep-alives](../src/specification.md#8-keep-alive) alongside the same `DATA` rules. It starts with a matching session and a fresh secret master. The network can delay or suppress A’s acceptance, and the adversary can learn any session’s master through an explicit disclosure event. Probe results are conditional on this session model.

## Reproduce the proofs

Run these commands from the repository root with [Tamarin](https://tamarin-prover.com/manual/master/book/002_installation.html) 1.12.0 and Maude 3.5.1.

```sh
tamarin-prover --prove --quit-on-warning --stop-on-trace=SEQDFS verification/adp.spthy +RTS -N2 -RTS
tamarin-prover --prove --quit-on-warning --stop-on-trace=SEQDFS verification/transport.spthy +RTS -N2 -RTS
tamarin-prover --prove --quit-on-warning --stop-on-trace=SEQDFS verification/probes.spthy +RTS -N2 -RTS
```

Check that every result says `verified`. Expect 19 results for the handshake, eight for transport and eight for probes. Five lemmas run in two theories each. The 30 distinct lemmas comprise 24 universal properties and six [execution witnesses](https://tamarin-prover.com/manual/master/book/007_property-specification.html). Tamarin proves all helper lemmas. The theories impose no trace restrictions.

## Handshake

An active adversary controls the network across concurrent sessions and can disclose individual static and cookie keys at any time. An honest identity is the hash of a model-generated public key. Its static key can still leak. A pins B’s public key for each attempt.

A **matching exchange** means A sent `AUTH` and B validated it with the same identities, `App_ID` and master. A may still be waiting for `ACK`. For such exchanges, the **disclosure condition** requires B’s static key and either A’s static key or the exact cookie key B used. Disclosing a different epoch’s key does not qualify.

| Lemma | Guarantee |
|---|---|
| `cookie_binding` | B issued the cookie for the same application and observed source address unless the sealing key leaked before validation. |
| `kem_secret_source` | Learning a fresh honest encapsulation secret for an honest identity requires prior disclosure of its static key. |
| `responder_agreement` | B’s validation for an honest A implies a matching earlier `AUTH` unless A’s static key or the exact cookie key leaked before validation. |
| `initiator_agreement`, `initiator_key_confirmation` | If B’s static key stayed secret until A accepted, B checked A’s exact cookie and `ct_B` and agreed on both identities, application, master and observed client address. This holds even after cookie-key disclosure. |
| `challenge_transcript` | Given matching `AUTH` fields, B issued the challenge with A’s `Nonce_A`, cookie and `ct_A` unless its sealing key had leaked by validation. |
| `responder_transcript`, `initiator_transcript` | Starting from either peer’s acceptance, trace the same fields through challenge issuance, `AUTH` and validation in order. The peer’s static key must remain secret until acceptance and the sealing key until validation. |
| `unique_initiation`, `accepted_once` | Distinct initiator exchanges have distinct masters. A accepts each master at most once. |
| `retry_same_master` | Revalidating the same cookie and `ct_B` gives B the same master, traffic keys and `SID`. B may validate a retransmitted `AUTH` more than once. |
| `traffic_secrecy`, `matching_master_auth_secrecy` | Learning either traffic key, `master` or `K_auth` in a matching exchange requires the disclosure condition before the adversary learns the secret. |
| `initiator_accepted_secrecy`, `responder_checked_secrecy` | Starting from either peer’s acceptance alone, the traffic-key bound holds for an honest peer unless the corresponding agreement exception applied before acceptance. |

## Transport

The adversary can choose known application messages. Fresh secret payloads test confidentiality. Receivers match the verified source address and check the version, type, `SID`, nonce and sealed body under the receive key.

| Lemma | Guarantee |
|---|---|
| `matching_session_confidentiality` | Learning a fresh `DATA` payload in a matching exchange requires the disclosure condition. |
| `matching_session_authenticity` | Each accepted `DATA` record in a matching exchange has an earlier identical send in the correct direction unless the disclosure condition already held. Multiple receipts may correspond to one send. |
| `cross_session_isolation`, `no_reflection` | A sealed body can be accepted only with its original session, direction, type, nonce and plaintext. The probe theory repeats both checks with all three record types. |

## Probes

| Lemma | Guarantee |
|---|---|
| `payload_secrecy_with_probes`, `authenticated_records` | Until the session master leaks, fresh application payloads remain secret and every accepted `DATA`, `PING` or `PONG` has an earlier identical send in the correct direction. |
| `ping_token_source` | The token echoed in a `PONG` came from a matching `PING` sent by the peer or was already known to the adversary. |
| `probe_once` | Each outstanding probe can be confirmed at most once. |
| `pong_confirms_ack` | B accepting a `PONG` implies A already accepted `ACK` unless the session master had leaked. |

## Execution witnesses

- `honest_exchange` and `retry_possible` exercise normal completion and duplicate `AUTH` without disclosures.
- `dual_static_limit` and `cookie_static_limit` recover both traffic keys after an honest exchange. The first discloses both static keys. The second discloses only B’s static key and the session’s cookie key. All disclosures occur after A accepts.
- `bidirectional_data_and_replay` exercises both directions and repeated delivery of the same `DATA` record within one session.
- `probe_possible` shows B sending a probe before A verifies `ACK` and receiving the reply afterwards.

## Scope

- A fresh secret encrypted to a public key models encapsulation. The matching private key recovers it. Separate symbolic functions model KMAC labels, hashes and truncation without collisions. Ideal authenticated encryption binds the public nonce and associated data to the plaintext.
- All cookie epochs remain usable and sessions persist. Probes use fresh tokens and consume one outstanding token on confirmation. The model omits clocks, retry scheduling, expiry and retirement. It makes no delivery or timeout guarantee.
- Source addresses are adversary-controlled public values. Physical return routability requires the off-path assumption in the [specification](../src/specification.md#9-security-properties-satisfied). B retains no challenge state. The model exposes `SID` upon validation of `AUTH`.
- These symbolic proofs exclude endpoint memory disclosure, packet parsing, concrete collision probabilities, computational post-quantum security and correctness of the Rust implementation.
