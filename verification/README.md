# Symbolic verification of ADP

The [handshake theory](adp.spthy) models the first four flights of [ADP](../src/specification.md#3-handshake-sequence). The [transport theory](transport.spthy) runs the same handshake with the fifth flight, application traffic and probes. Each validator can play either role in concurrent sessions on an adversary-controlled network.

## Reproduce the proofs

Run [check.sh](check.sh) from the repository root with [Tamarin](https://tamarin-prover.com/manual/master/book/002_installation.html) 1.12.0 and Maude 3.5.1.

```sh
./verification/check.sh
```

The script runs the three trace theories and the privacy theory with `--diff`. It fails on warnings, incomplete proofs, counterexamples or a missing equivalence result. An `all-traces` lemma is an invariant. An `exists-trace` lemma demonstrates a possible execution. Tactics prioritize proof goals without restricting traces.

## Authentication and admission

The [shared rules](handshake.inc) expose the authenticated public-key directory. A sends its encrypted reference in `INIT`. Both peers include the complete `INIT` in the associated data of `CHALLENGE`. B resolves the reference, encapsulates to A’s static key and seals the reference and authentication key in an address-bound cookie. The only output of the challenge rule is the network message.

- `challenge_transcript` binds A’s response to the original `INIT` and B’s challenge. `cookie_binding` checks the application, responder, client identity, source address, authentication key and epoch.
- `responder_agreement` and `authenticated_allocation` require a matching client proof covering the ephemeral public key before B allocates state on flight three. The exceptions are prior disclosure of A’s static key or the cookie key for that epoch. Disclosure of B’s static key alone does not excuse a missing client proof.
- `initiator_agreement` requires a matching admission and master before A accepts the `ACK`, unless B’s static key or the key that sealed the cookie leaked first. `initiator_transcript` and `responder_transcript` check that each peer agrees on the challenge and the authenticated exchange in flight order.
- `honest_exchange` exercises a duplicate `AUTH` before A accepts. `unique_initiation`, `accepted_once` and `reference_key_used_once` check uniqueness. `aead_nonce_unique` in the transport theory covers the encrypted reference, the cookie, the challenge and session records.

### Cookie consumption

Each epoch starts with an empty `Spent` table. On a valid `AUTH`, B atomically tests membership, adds the cookie and caches the reply. The `cache_miss` restriction expresses the local membership test on the supplied table. `cache_grows` proves by induction that an insert preserves previous entries. `cookie_consumed_once` prevents a second admission. `retry_same_master` checks that an exact retry from the same endpoint uses the original master and ACK.

## Key disclosure and forward secrecy

The [key schedule](../src/specification.md#4-key-derivation) uses two variable-length KMAC256 outputs. [`initial704(ss_B)`](wire.inc) supplies `K_ref`, `Nonce_ref` and `K_ch` (32, 24 and 32 bytes). [`traffic768(master)`](traffic.inc) supplies `K_A2B`, `K_B2A`, `SID` and the initial `Token` (32, 32, 16 and 16 bytes). Each slice is a public function of the full output. The model assumes disjoint slices of a pseudorandom output reveal nothing about one another.

The transport theory publishes `SID` with every record. `traffic_material_source`, `a2b_key_source`, `b2a_key_source` and `initial_token_source` require prior knowledge of the master to recover the full output, either traffic key or the initial token. `reference_protection` covers all three slices of the initial output.

The adversary may obtain static keys and individual cookie keys independently at any time. The [authentication lemmas](security.inc) and [forward-secrecy lemmas](forward.inc) distinguish the early key from the traffic keys.

| Disclosure | Consequence in the model |
|---|---|
| B’s static key | The reference key, reference nonce and challenge key become recoverable from a recorded `INIT`. See `reference_protection` and `reference_disclosure`. |
| Both static keys after acceptance | The adversary can recover the authentication key `k`. See `late_static_disclosure`. |
| One cookie key before admission | The adversary can forge an admission for an unchallenged address without either static key. See `cookie_compromise`. |
| The matching cookie key after `AUTH` | A can accept a forged `ACK` with a master known to the adversary even if B never allocates a session. See `cookie_compromise_forged_ack`. |
| The matching cookie key after acceptance | The adversary can recover `k` from the recorded cookie without either static key. See `late_cookie_disclosure`. |
| All of the above | For matching honest `AUTH` and admission events, the ephemeral secret, master, full traffic output, both traffic keys and initial token remain secret. See `ephemeral_secrecy` and `traffic_secrecy`. |

Matching events agree on both identities, application, address, cookie, authentication key and ephemeral public key. The matching-session result assumes the ephemeral private key and encapsulation secret remain unavailable. `initiator_accepted_secrecy` and `responder_key_secrecy` start from one party’s local event and account for impersonation before acceptance or admission.

## Records and keep-alives

The [transport theory](transport.spthy) combines the handshake with [confirmation](confirmation.inc), [DATA](data.inc) and [probe rules](probes.inc). B authenticates A on `AUTH`. The first valid `DATA` or matching `PONG` confirms the traffic keys. The confirming `DATA` is delivered in that same transition.

- `matching_confirmation` links B’s first valid record to A’s acceptance of the same master. `responder_waits` prevents B from sending application data before confirmation. `confirmation_once` checks that each session activates at most once.
- `matching_session_authenticity` covers the origin and direction of DATA, PING and PONG. `matching_session_confidentiality` protects private payloads. `cross_session_isolation` and `no_reflection` check record binding.
- `bidirectional_data_and_replay` demonstrates delivery of the first DATA twice within one session, followed by a reply. This replay is permitted.
- `ping_token_source` and `pong_token_source` trace tokens to issuance or derivation in the same session, or to prior adversary knowledge.
- `handshake_idle_confirmation` covers the immediate PONG. `handshake_probe_recovery` exercises the retry with the same derived token. `handshake_regular_probe` completes a regular probe after DATA confirmation.

The [standalone probe theory](probes.spthy) also allows direct master disclosure. It checks token matching, one confirmation per probe and record origin independently of key establishment.

## Initiator privacy

The [privacy theory](privacy.spthy) compares two candidate initiators using [observational equivalence](https://tamarin-prover.com/manual/master/book/007_property-specification.html#observational-equivalence). Both candidates and B have public keys in a fixed directory order. Only the choice of sender changes. The observer sees the encrypted reference, cookie, challenge, client MAC, ephemeral public key and ciphertext, server MAC, SID and a first encrypted DATA packet with fixed content.

`init_reachable` and `honest_reachable` exercise both worlds. The comparison excludes key disclosures, identifying network metadata and an interactive responder oracle. It provides no anonymity guarantee for real network endpoints.

## Scope

- [Wire terms](wire.inc) model both KEMs as encryption of a fresh secret under a public key. The model assumes ideal encryption and MACs, domain separation, unique directory bindings, collision-free hashes and truncation, and fresh random values. It omits encoding checks, implicit rejection and the probability of nonce collisions.
- `authHash` binds the cookie and ephemeral public key in both the client MAC and the final transcript. `finalkey` hashes this digest, the client MAC and the ACK header. The model abbreviates the server MAC as `server(m)` because the master term fixes the final hash and `SID`.
- Epochs and sessions remain available indefinitely. The model omits expiry, deadlines, resource limits and process-memory compromise. Source addresses are public network inputs. Physical return routability requires the [off-path assumption](../src/specification.md#return-routability).
- Tamarin checks symbolic properties. The proofs do not establish computational security levels or verify the Rust implementation.
