# Symbolic verification of ADP

The [handshake theory](adp.spthy) models the [five-flight exchange](../src/specification.md#3-handshake-sequence). A sends an ephemeral key in `INIT` and an encrypted 16-byte reference in `AUTH`. B resolves the reference against authenticated public keys and sends an encrypted `ACK`. A accepts B on verifying that reply. B authenticates A only on receipt of the first valid `DATA` or a `PONG` carrying the token from `ACK`.

## Reproduce the proofs

Run from the repository root with [Tamarin](https://tamarin-prover.com/manual/master/book/002_installation.html) 1.12.0 and Maude 3.5.1.

```sh
for theory in adp transport probes; do
    tamarin-prover --prove --quiet --quit-on-warning --stop-on-trace=SEQDFS \
        "verification/$theory.spthy" +RTS -N1 -A16m -RTS
done
```

Check each summary for `verified` on every lemma. An `all-traces` lemma is an invariant. An `exists-trace` lemma demonstrates a possible execution. The tactics in [handshake.inc](handshake.inc) prioritize proof goals without restricting the traces.

## Handshake

The [shared rules](handshake.inc) allow concurrent exchanges under an active network adversary. Each validator can play either role. Static keys and individual cookie keys can be disclosed independently at any time.

The public constructor `target16(app,b)` models the [16-byte target hint](../src/specification.md#identity-ref). B matches it before issuing a challenge. The application identifier remains a separate input to cookie authentication and key derivation.

- `cookie_binding` binds a returned cookie to B, the application and the observed source endpoint unless the sealing key leaked before use. `challenge_transcript` also checks the original `INIT` and ephemeral encapsulation.
- `initiator_agreement` requires a matching reply from B before A accepts, unless B’s static key already leaked. `responder_agreement` requires a matching acceptance by A before B confirms, unless A’s static key already leaked. Agreement covers the identities, application, `AUTH`, `ACK`, observed address and master.
- `auth_is_not_confirmation` demonstrates that a sender can cause B to create pending state for a public identity without either static key. `honest_exchange` exercises a duplicate `AUTH` and confirmation by `PONG` without any disclosures.
- `unique_initiation`, `accepted_once`, `confirmed_once` and `retry_same_master` check uniqueness and cached replies. The model assumes atomic first use of each cookie. A retry records the original reply, already available to the network.

## Key disclosure

A matching exchange has the same identities, application and `AUTH` at both peers. The [secrecy lemmas](security.inc) require all listed disclosures before the adversary learns each secret. The witnesses show that the listed disclosures suffice after confirmation.

| Secret | Required disclosures | Invariant | Witness |
|---|---|---|---|
| Reference key, derived nonce or ACK key for a matching challenge | B’s static key and that cookie’s sealing key | `reference_forward_secrecy` | `reference_disclosure` |
| Master or either traffic key for a matching exchange | Both static keys and that cookie’s sealing key | `traffic_secrecy` | `traffic_disclosure` |

`reference_protection` also covers challenges chosen by an impostor. Learning the reference key still requires B’s static key. The references themselves are public. These are key-secrecy results. Anonymity and indistinguishability between initiators remain outside the proof.

`initiator_accepted_secrecy` and `responder_confirmed_secrecy` start from local acceptance. They distinguish impersonation after early compromise of the peer from later recovery of traffic keys.

## Records and keep-alives

The [transport theory](transport.spthy) uses the same handshake, [confirmation](confirmation.inc) and [DATA](data.inc) rules. It checks payload confidentiality and record origin under the traffic-key disclosure bound. B can send application data only after confirmation. The replay witness delivers the first `DATA` twice, then sends a reply. Direction, session, type, nonce and payload remain bound to the sealed body.

The [probe theory](probes.spthy) starts at ACK creation with a fresh master and an explicit disclosure rule. It checks authenticated records, token matching, one confirmation per probe and recovery when the fifth flight is lost. The network can delay or suppress ACK acceptance. Results for regular probes are conditional on this session model.

## Scope

- Encrypting a fresh secret to a public key models honest encapsulation. The matching private key recovers the secret. A treats decapsulated secrets and incoming ACK tokens as atomic values. The model assumes ideal authenticated encryption, collision-free hashes and truncation, domain separation and unique directory bindings. It omits invalid encodings and implicit rejection.
- The master term factors out repeated inputs. Its `base` commits to the early transcript and `AAD_R`. These and the full initiator identity determine `AUTH`. The final hash adds the ACK fields and initiator identity. The server MAC takes the master as its symbolic argument since the final hash and SID are fixed by it.
- Cookie epochs and sessions remain available indefinitely. Erasure means the corresponding key is never disclosed. The model allows both confirmation records to be in flight, and the probe model allows a late retry of the initial token. It omits clocks, expiry, retry deadlines and endpoint memory compromise. Source addresses are public network inputs. Physical return routability requires the [off-path assumption](../src/specification.md#return-routability).
- These proofs concern the symbolic protocol. They do not establish computational post-quantum security or verify packet parsing or the Rust demo.
