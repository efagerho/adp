# Symbolic proof of the ADP v1 handshake

[The Tamarin theory](adp.spthy) models the four flights in the [ADP specification](../src/specification.md#2-handshake-sequence). An active network adversary can create identities, initiate exchanges, and intercept, alter, replay or suppress packets across arbitrarily many concurrent sessions. Static identity keys and individual cookie keys may be disclosed independently at any time.

## Reproduce the proof

From the repository root, run the following command with Tamarin 1.12.0 and Maude 3.5.1.

```sh
tamarin-prover --prove --quit-on-warning --stop-on-trace=SEQDFS verification/adp.spthy +RTS -N2 -RTS
```

The final summary should report **10 verified lemmas**, seven universal properties and three execution witnesses. The theory has no assumed trace restrictions or admitted lemmas. Tamarin reconstructs the proofs, including the two auxiliary results marked `reuse`. [Tamarin installation](https://tamarin-prover.com/manual/master/book/002_installation.html) · [Trace properties](https://tamarin-prover.com/manual/master/book/007_property-specification.html)

## Results

| Lemma | Verified statement |
|---|---|
| `responder_agreement` | If B validates `AUTH` for an honest A, A previously sent `AUTH` with the same identities, application and master, unless A’s static key or a B cookie key was disclosed before validation. |
| `initiator_agreement` | If A accepts an honest B’s `ACK`, B previously validated the exchange with the same identities, application, master and observed client address, unless B’s static key or a B cookie key was disclosed before acceptance. |
| `initiator_key_confirmation` | Even with cookie-key disclosure, A’s acceptance implies B validated the same identities, master and observed address, provided B’s static key was still secret. This statement leaves B’s application identifier unspecified. |
| `traffic_secrecy` | For matching honest executions, learning either traffic key requires prior disclosure of B’s static key **and** either A’s static key or the exact cookie key used in the session. |
| `cookie_binding` | B can use a cookie only for the application and source address for which it previously issued that cookie, unless the particular sealing key was already disclosed. |
| `retry_same_master` | All validations by B of the same cookie and `ct_B` yield the same master, hence the same `SID` and traffic keys. |
| `kem_secret_source` | In the ideal KEM model, learning a fresh honest encapsulation secret sent to an honest public key requires disclosure of the recipient’s static private key. |
| `honest_exchange` | Two distinct honest peers can complete all four flights with matching keys and no disclosures. |
| `retry_possible` | B can answer a duplicate `AUTH` and A can subsequently accept, with no disclosures. |
| `dual_static_limit` | There is a completed honest session in which later disclosure of both static private keys suffices to recover both traffic keys while all cookie keys remain secret. |

Agreement is deliberately non-injective at B. A single transmission by A can justify several validations of a retransmitted packet by B. The event `CheckedAuth` records successful MAC verification. The Rust session table’s handling of that event is outside the theory.

## What the proof models

- **Keys and identities.** Each honest identity is the hash of its static public key. The initiator’s selected responder key is its pin for the attempt. The model also permits selection of adversary keys and accepts arbitrary client keys in `INIT`. Authentication refers to the key identity. Binding a public key to a person or service is an out-of-band assumption.
- **KEM and key schedule.** A fresh symbolic secret encrypted to the recipient represents each encapsulation. Decapsulation with the matching private key yields that secret. The model preserves the actual arguments and separate labels for `k`, `master`, the directional keys, `SID` and both MACs. Only public constructor operations and the declared decryption equations are available to the adversary. An unmatched ciphertext has no successful decryption equation.
- **Cookies and retries.** The encrypted cookie authenticates its nonce, application, source address, initiator identity and intermediate key. The public nonce is split so different cookies can share a prefix. A validates the full confirmation MAC. B retains no challenge state. The adversary can replay packets. B may accept any of its previously generated cookie keys, a conservative relaxation of the two-epoch window for the universal properties. Both honest completion and retransmission can occur within one epoch.
- **Network and scope.** Source addresses are public values under adversary control. Cookie binding proves equality of the observed addresses at issuance and use. Physical return routability requires a separate off-path network assumption. The model exposes `SID` as soon as B validates `AUTH`, allowing for its immediate use in `PING`. It abstracts from packet parsing, clocks, session eviction, application data and endpoint memory disclosure.

These are symbolic theorems under ideal encryption, collision-free symbolic hashes and domain-separated KMAC operations. A computational post-quantum reduction for ML-KEM/KMAC, concrete collision probabilities and correctness of the Rust implementation require separate analyses.
