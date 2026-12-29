# QROM argument for the 192f xi-proof (outline, not a proof)

| | |
|---|---|
| Status | Working outline for review. It states the theorem we need, the reduction we intend, and how each term scales. No step below is claimed as proven yet. |
| Construction | suite `0x0102`: faest-ref v3 core, FAEST-EM-192f parameters (λ = 192, τ, w_grind = 8, QuickSilver degree 7), relation of spec 8.2, `external/xi_faest` |
| Spec | DISCRETE-AUTH-SPEC-001 8.2 (relation and bound context) and 8.3 item 3 |
| Companion | `external/xi_faest/CHECKS-192f.md` (relation-specific soundness terms, independent Python verifier) |

## 1. What has to hold

Spec 8.3 item 3 asks for knowledge soundness with the bound context, argued in the QROM, at
category 3, that survives many valid proofs (strong unforgeability), explicit for many proofs and
many keys, for the exact transcript and parameters. For the rescue path the property that protects
funds is multi-key strong unforgeability:

**Target theorem (to be proven).** Let N honest keys be generated from independent uniform 32-byte
seeds ξ_1..ξ_N, with statements ρ_i = SHAKE256(ξ_i ‖ 0x06 ‖ 0x05)[0..32] and full encoded keys pk_i.
A quantum adversary makes q quantum queries in total to the transcript oracles, and Q_s classical
queries to a prover oracle that, for any i and any context ctx of its choice (adaptively), returns
a fresh proof for (pk_i, ctx). It wins if it outputs (i, ctx*, π*) that verifies under pk_i and
ctx*, where (ctx*, π*) was not returned by the prover oracle for i. Then

  Adv ≤ ε_inv(N) + ε_zk(Q_s, q) + N · ε_fs(q) + ε_dom

with the four terms of section 3.

Strong (not only existential) unforgeability matters here because the transaction id commits
to the proof bytes: a mauled valid proof would be transaction malleability.

## 2. Exact objects

- **Relation.** One Keccak-f[1600] permutation: 34 input bytes ξ ‖ 06 ‖ 05 with SHAKE256 padding,
  32 public output bytes ρ (spec 8.2). Encoded as 26,112 degree-≤7 constraints over GF(2^192).
- **Bound context.** 106 bytes, absorbed first: domain `discrete-pq-xi-proof-v1`, LE16 suite id,
  chainId, SHA3-256(pk), LE32 keyRef, digest v3 (`src/crypto_pq/PqXiProof.cpp`,
  `xiProofContext`). Every transcript oracle input starts after μ, which is computed over this
  context and ρ. So oracle inputs for different (pk, ctx) never coincide except by a hash collision.
- **Transcript.** FAEST v3 rounds unchanged: μ, chall_1 (VOLE consistency), chall_2
  (QuickSilver), chall_3 with w_grind = 8 grinding bits. The prover's root seed is 32 bytes of
  fresh randomness per proof (the backend patch; test `ProofsAreRandomizedForTheSameContext`).

## 3. The terms and how they scale

**ε_inv(N): inverting one of N keys.** Recovering any ξ_i from ρ_i is an N-target preimage problem
on a 256-bit-to-256-bit truncated SHAKE256 map. Generic cost is about 2^256 / N classical work
(and the quantum N-target Grover bound below that only by the usual square root). For N ≤ 2^64
keys that is ≥ 2^192 classical work, the AES-192 level of category 3. It does not depend on q_s.
Assumption: one-wayness of truncated SHAKE256 used as a concrete function, not as an oracle.

**ε_zk(Q_s, q): simulating the honest proofs.** The reduction answers prover queries with the
VOLEitH honest-verifier simulator and reprograms the transcript oracles at points that contain the
per-proof fresh randomness. The intended tool is adaptive reprogramming in the QROM (Grilo,
Hövelmanns, Hülsing, Majenz, Asiacrypt 2021), whose cost has the form
O(Q_s · sqrt(q / 2^k)), where k is the min-entropy of the reprogrammed input. To fix: which input
is reprogrammed and its k (the 32-byte root seed gives up to 256 bits; the salt that reaches each
oracle may be shorter). Linear in Q_s, square root in q. Spec 8.3 item 2 caps Q_s at 2^64 per key.

**ε_fs(q): forging for one fixed key without ξ.** This is the soundness of the Fiat–Shamir'd
VOLEitH proof in the QROM. The plan is to take the QROM analysis that Baum, Beullens, Braun,
Delpech de Saint Guilhem, Klooß, Majenz, Mukherjee, Orsini, Ramacher, Rechberger, Roy and Scholl
give for FAEST's own Fiat–Shamir transform ("Shorter, Tighter, FAESTer", IACR ePrint 2026/164)
and instantiate it with our relation's per-round errors. Because our rounds and parameters are
FAEST-EM-192f's, only the relation-dependent errors change, and CHECKS-192f.md computes them:
VOLE hash ε_v = 2^-763.6, ZK hash ε_zk = 2^-192 (1 + 2^-34.7), QuickSilver (1 + 7) · 2^-192.
The scaling in q comes from that theorem and is the main thing still to read. A query-linear
bound q · 2^-λ' would be the good case; a multi-round measure-and-reprogram bound loses a
polynomial in q per round and would cost bits.

**N · ε_fs: many keys.** Every oracle input is bound to (pk, ctx), so a forger against N keys gives
a forger against one by guessing the index: a factor N in the worst case. A tight multi-key bound
may follow from that domain separation (each key sees an independent oracle), but is not claimed.

**ε_dom: oracle collisions and domain separation.** Collisions between transcript inputs of
different keys or contexts (about q^3 / 2^256 for a quantum collision search on 256-bit outputs),
and the separation between SHAKE256 used inside the relation (ξ ‖ 06 ‖ 05, 34 bytes, no prefix)
and SHAKE256 used as the transcript oracles. This separation must be argued explicitly, because
the relation evaluates the same permutation the oracles are modeled by.

## 4. Open items, in order

1. Read the QROM theorem of ePrint 2026/164, check that its assumptions hold for a relation other
   than EM-AES (it argues unforgeability via the key's one-wayness; ours replaces that with
   truncated SHAKE256), and write ε_fs(q) as a concrete expression.
2. Strong unforgeability. FAEST's published analysis targets EUF-CMA. We need the strong notion:
   no second valid proof for an answered (key, context). Kulkarni and Xagawa give such an argument
   for MPC-in-the-Head signatures through a "non-divergency" property (IACR ePrint 2024/1069). An
   analogous property for VOLEitH is not established.
3. Fix k for ε_zk against the code, and the per-key proof cap.
4. The domain-separation argument of ε_dom.
5. A concrete number: Adv for N = 2^64, Q_s = 2^64, q = 2^128, against category 3.
6. External review. Mira's separately signed assessment is arranged by the project lead.

## 5. Test vectors for the independent verifier

The Python verifier `external/xi_faest/pyverify/xi_verify.py` recomputes μ, every challenge, all
26,112 constraints, the ZK hash and grinding from its own Keccak and field code. It still takes
faest-ref's unmodified `vole_reconstruct` output from C (GGM/BAVC opening and CRT masks), so it is
independent of our relation and transcript code but not of that faest-ref part. Its published
cross-check (results/cross_check.txt) agrees with C on honest proofs and on rejected ones: wrong
ρ, wrong context and one flipped byte in each proof field. A vector file (ρ, context, proof,
expected verdict) for valid and malformed witnesses at a fixed public revision is the next step.
