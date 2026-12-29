# Emergency block-work budget for xi-proofs (proposal)

| | |
|---|---|
| Status | Proposal for review. Written before the replay results it judges. |
| Applies to | DISCRETE-AUTH-SPEC-001 8.3 item 4 (measured cost), suite `0x0102` (FAEST-EM-192f) |
| Measured by | `PqXiRecoveryReplay.FullBlockOfProofsOnOneCore` in `tests/test_pq_xi_recovery.cpp`, run by the "Replay a full block of xi-proofs on one core" CI step |

## 1. What the budget covers

The one-core consensus work a node does for the recovery part of one block:

- parsing every recovery transaction from its wire bytes,
- the semantic check and the input check of each, which verifies every xi-proof and the
  per-proof fee floor,

for two blocks:

1. **Worst valid block.** `MAX_XI_PROOFS_PER_BLOCK` = 20 proofs as five transactions of
   four key groups (the proof-count maximum; 20 one-input migrations would be 1,004,620 B
   and do not fit `MAX_BLOCK_SIZE_INITIAL`, 19 do).
2. **Late-rejected block.** The same block with the last proof altered inside its body, so
   it is refused only by the final challenge comparison, after all 20 verifications.

Not covered: header and PoW checks, UTXO lookups and the rest of block work that every
block already pays. The replay passes inputs as resolved.

## 2. The budget

| Quantity | Budget |
|---|---|
| Replay time, warm, p95 | ≤ 1.0 s |
| Replay time, cold (first block after start) | ≤ 1.5 s |
| Peak resident memory added during the replay | ≤ 64 MiB |
| Same limits for the late-rejected block | yes |
| Work per distinct invalid (proof, context) | at most one full verification (known-bad cache) |

**Why 1.0 s.** It is the spec 8.3 per-proof target (50 ms on one low-end core) applied to
the whole block at the consensus cap of 20 proofs, so it adds no new target: it states the
existing one for a block instead of for one proof. At `DIFFICULTY_TARGET` = 90 s it is
about 1.1 % of the block interval of the slowest node we intend to support. Propagation is
set by miners and relays, which run the SIMD codes far below this.

**Reference core (named).** One core of a Raspberry Pi 4 Model B, Cortex-A72 at 1.5 GHz,
running the field code a node built for it ships: `neon`. This is the low-end node the
budget protects.

**Provisional proxy.** Until someone runs the replay on that board, CI reports one pinned
core (`taskset -c 0`) of the GitHub `ubuntu-24.04` runner, with its CPU model printed in the
log, for every field code it can run. The proxy for the reference is `sse2`, the code an
x86-64 node without AVX2 ships. `u64` (portable C) is reported too, but a release node uses
it only on CPUs with neither SSE2 nor NEON. The proxy is faster than the reference, so
passing on it is necessary, not sufficient.

Samples: 30 warm per block and field code in each of three fresh processes, which gives
three cold samples.

## 3. Decision rule, fixed before the numbers

1. If the late-rejected and the valid block meet section 2 on the reference core with
   `neon`: keep 20 proofs per block and spec 8.3 as written.
2. If not, one of these goes to review as an explicit change. Neither is an implicit
   exemption for the emergency:
   - **(a) Lower the cap.** Set `MAX_XI_PROOFS_PER_BLOCK` to the largest N whose replay
     meets section 2 on the reference core. Throughput is about 960 × N keys a day at 90 s
     blocks (19,200 at N = 20). Spec 8.3 is unchanged.
   - **(b) Change the target.** Amend spec 8.3 item 4 with the text below, keeping 20
     proofs:
     > Verification ≤ 50 ms and ≤ 64 MiB on one core of the reference low-end node *named
     > in XI-BLOCK-BUDGET*, with the field code nodes ship for it, and a full one-core
     > replay of a block at the consensus proof cap within the block budget there.

   This proposal prefers (a), because it keeps the published target and costs only
   recovery throughput.

## 4. Open

- A reference-core run (Cortex-A72, `neon`). The CI numbers are a proxy only.
- A block-level replay through the chain (header, UTXO and nullifier store) in
  `PqChainTests`, to bound the part section 1 leaves out.
- The byte-heaviest block (256-input migrations: one proof and 255 key references each)
  as a parsing case.

## 5. Results (added after the run, sections 1–4 unchanged)

CI run on commit `0f51be8`, GitHub `ubuntu-24.04` runner, one core pinned with `taskset -c 0`,
CPU reported as AMD EPYC 7763. Block: five transactions, 20 proofs, 986,720 B. Three
processes, 30 warm samples each per block and field code; the table gives the range over the
three processes.

| Field code | Block | Cold (ms) | Warm p50 (ms) | Warm p95 (ms) | Parse (ms) | Peak RSS added |
|---|---|---|---|---|---|---|
| avx2 | valid | 139–140 | 139–140 | 140–142 | 0.08–0.09 | 1.3 MiB |
| avx2 | last proof rejected | 139–141 | 139 | 140–141 | 0.07–0.09 | 0.6 MiB |
| sse2 | valid | 1,136–1,174 | 1,137–1,138 | 1,143–1,156 | 0.11–0.16 | 1.3 MiB |
| sse2 | last proof rejected | 1,135–1,137 | 1,135–1,136 | 1,141–1,153 | 0.10–0.11 | 0.6 MiB |
| u64 | valid | 2,545–2,556 | 2,549–2,550 | 2,558–2,570 | 0.13 | 1.3 MiB |
| u64 | last proof rejected | 2,546–2,551 | 2,546–2,549 | 2,552–2,567 | 0.13–0.14 | 0.6 MiB |

Every replay counted 20 full verifications. The late-rejected block costs the same as the
valid one, so the alteration was caught only at the end. Parsing is under 0.2 ms and memory
is far inside 64 MiB: the time is all proof verification.

**Against section 3.** `sse2`, the proxy for the reference, needs 1.14–1.16 s at p95 on a
server core, over the 1.0 s budget before the slower reference core is even measured. Rule 1
does not hold, so rule 2 applies. Per proof that is about 57 ms on this core, already above
the spec 8.3 target of 50 ms. On the proxy alone, option (a) gives N = 17 (17 × 57 ms ≈ 0.97 s);
on the reference core N will be lower and needs the Cortex-A72 run. `avx2` meets the budget
by a factor of seven.
