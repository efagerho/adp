# Symbolic verification of ADP

The [handshake theory](adp.spthy) models the [five-flight exchange](../src/specification.md#3-handshake-sequence). A sends an ephemeral key in `INIT` and an encrypted 16-byte reference in `AUTH`. B resolves the reference against authenticated public keys and sends an encrypted `ACK`. A accepts B on verifying that reply. B authenticates A only on receipt of the first valid `DATA` or a `PONG` carrying the token from `ACK`.

## Reproduce the proofs

Run [check.sh](check.sh) from the repository root with [Tamarin](https://tamarin-prover.com/manual/master/book/002_installation.html) 1.12.0 and Maude 3.5.1.

```sh
./verification/check.sh
```

The script runs the three trace theories and the privacy theory with `--diff`. It fails on warnings, incomplete proofs, counterexamples or a missing equivalence result. An `all-traces` lemma is an invariant. An `exists-trace` lemma demonstrates a possible execution. Tactics prioritize proof goals without restricting traces.

## Handshake

The [shared rules](handshake.inc) allow concurrent exchanges under an active network adversary. Each validator can play either role. Static keys and individual cookie keys can be disclosed independently at any time.

The public constructor `target16(app,b)` models the [16-byte target hint](../src/specification.md#identity-ref). B matches it before issuing a challenge. The application identifier remains a separate input to cookie authentication and key derivation.

- `cookie_binding` binds a returned cookie to B, the application and the observed source endpoint unless the sealing key leaked before use. `challenge_transcript` also checks the original `INIT` and ephemeral encapsulation.
- `initiator_agreement` requires a matching reply from B before A accepts, unless B’s static key already leaked. `responder_agreement` requires a matching acceptance by A before B confirms, unless A’s static key already leaked. Agreement covers the identities, application, `AUTH`, `ACK`, observed address and master.
- `auth_is_not_confirmation` demonstrates that a sender can cause B to create pending state for a public identity without either static key. `honest_exchange` exercises a duplicate `AUTH` and confirmation by `PONG` without any disclosures.
- `unique_initiation`, `accepted_once` and `confirmed_once` check uniqueness. `reference_key_used_once` checks that A encrypts at most once per `K_ref`, even across different `AUTH` packets.
- `aead_nonce_unique` checks that two honest encryption events cannot share a key and nonce. The integrated transport theory covers cookies, references, ACKs and all session records. Random nonces are ideal fresh values. The proof checks reuse in the protocol logic and omits the probability of random collisions.

## Cookie consumption

Each epoch starts with an empty `Spent` table. Issuing a challenge leaves it unchanged. On a valid `AUTH`, B atomically tests membership, adds the cookie and caches the reply. The `cache_miss` restriction expresses the local membership test. It examines the table supplied to that transition.

`cache_grows` proves by induction that an insert preserves earlier entries. `cookie_consumed_once` then proves that a cookie cannot create a second session. `retry_same_master` checks that an exact retry from the same endpoint uses the original master and ACK. The original ACK remains available to the network.

`cookie_compromise_bypasses_address` exhibits a valid forged cookie for an address B never challenged. The trace requires a sealing-key disclosure and excludes all static-key disclosures.

## Key disclosure

A matching exchange has the same identities, application and `AUTH` at both peers. The [secrecy lemmas](security.inc) require all listed disclosures before the adversary learns each secret. The witnesses show that the listed disclosures suffice after confirmation.

| Secret | Required disclosures | Invariant | Witness |
|---|---|---|---|
| Reference key, derived nonce or ACK key for a matching challenge | B’s static key and that cookie’s sealing key | `reference_forward_secrecy` | `reference_disclosure` |
| Master or either traffic key for a matching exchange | Both static keys and that cookie’s sealing key | `traffic_secrecy` | `traffic_disclosure` |

`reference_protection` also covers challenges chosen by an impostor. Learning the reference key still requires B’s static key.

`initiator_accepted_secrecy` and `responder_confirmed_secrecy` start from local acceptance. They distinguish impersonation after early compromise of the peer from later recovery of traffic keys.

## Initiator privacy

The [privacy theory](privacy.spthy) uses [observational equivalence](https://tamarin-prover.com/manual/master/book/007_property-specification.html#observational-equivalence) to compare two possible senders. Both candidate keys and B’s key are public in both worlds. The directory order stays fixed. Only the choice of initiator changes.

- `honest_reachable` exercises the honest exchange through the encrypted ACK and the first PONG. The observer sees the public fields, including the SID.
- `chosen_reachable` lets an impostor choose the cookie and a known encapsulated secret after observing INIT. A returns AUTH.

The witnesses run on both sides. `Observational_equivalence` checks whether the observer can distinguish them. Both cases use the shared [handshake](wire.inc) and [record](record.inc) encodings. This comparison excludes key disclosures, metadata identifying the sender, application content and an interactive responder oracle. It does not claim network anonymity.

## Records and keep-alives

The [transport theory](transport.spthy) combines the full handshake, [confirmation](confirmation.inc), [DATA](data.inc) and [probe rules](probes.inc). `matching_session_authenticity` covers DATA, PING and PONG under the handshake disclosure bound. `matching_session_confidentiality` protects private payloads. B can send application data only after confirmation.

Each initial or regular probe can be retried once with the same token and a fresh nonce. `probe_once` checks that the receiver accepts at most one PONG per token, session and direction. The network can replay DATA within a session.

- `handshake_probe_recovery` confirms the session by PONG after B retries the ACK token.
- `handshake_regular_probe` confirms the session by DATA, then completes a regular round on A’s retry.
- `bidirectional_data_and_replay` delivers the first DATA twice, then sends a reply.

The [standalone probe theory](probes.spthy) also allows direct master disclosure. It checks token matching, one confirmation per probe and record origin independently of key establishment.

## Scope

- Encrypting a fresh secret to a public key models honest encapsulation. The matching private key recovers the secret. A treats decapsulated secrets and incoming ACK tokens as atomic values. The model assumes ideal authenticated encryption, collision-free hashes and truncation, domain separation and unique directory bindings. It omits invalid encodings and implicit rejection.
- The master term factors out repeated inputs. Its `base` commits to the early transcript and `AAD_R`. These and the full initiator identity determine `AUTH`. The final hash adds the ACK fields and initiator identity. The server MAC takes the master as its symbolic argument since the final hash and SID are fixed by it.
- Cookie epochs and sessions remain available indefinitely. Erasure means the corresponding key is never disclosed. The model allows both confirmation records to be in flight and permits late retries. It omits clocks, expiry, retry deadlines and endpoint memory compromise. Source addresses are public network inputs. Physical return routability requires the [off-path assumption](../src/specification.md#return-routability).
- These proofs concern the symbolic protocol. They do not establish computational post-quantum security or verify packet parsing or the Rust demo.
