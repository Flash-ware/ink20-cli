# INK-20 V1.0 Formal Protocol Specification & Cryptographic Audit Matrix

**Protocol Identifier:** `ink-20:v1.0`  
**Target Rollup:** Ink Mainnet (`chainId = 57073`)  
**Proof-of-Work Engine:** `BSF-1` (*Bytecode State Folding v1*)  
**Genesis Inscription:** `$INKS` (`Max Supply = 21,000,000`)

---

## 1. Abstract & Motivation

OP-Stack rollups settle batched L2 execution traces into Ethereum L1 EIP-4844 blobs using general-purpose sliding-window compressors (`Zstd` / `Brotli`). Because short EVM transaction payloads contain sparse ABI zero-padding, repeated 4-byte function selectors, and recurring opcode motifs, raw L2 batches exhibit structural redundancy that motivates open, domain-specific dictionary benchmarks (`op-dict-corpus`).

**INK-20** is an independent, permissionless, zero-contract-storage **Proof-of-Compression** inscription standard on Ink L2 (`chainId = 57073`). Miners execute **Bytecode State Folding (`BSF-1`)**: expanding a deterministic `16 KB` block reference frame from a live Ink block hash and folding a `32 KB` Argon2d-DAG dictionary scratchpad through `512` data-dependent ARX mutations before evaluating a `BLAKE2s-256` commitment gate.

### Scope & Verifiability (Code-Aligned Guarantees)
- **Deterministic Corpus Reproducibility:** Every accepted `$INKS` mint inscribes an immutable 4-nonce tuple (`cnonce`) anchored to a specific Ink L2 block. Any independent verifier can reconstruct the exact `32 KB` folded dictionary state directly from L2 calldata without trusted intermediaries.
- **No Unverified Claims:** INK-20 is an open-source protocol experiment and makes no claims of official affiliation with Kraken, the Ink sequencer team, or Optimism. All tokenomics, orderbook splits (`95% / 3% / 2%`), and PoW verification rules are strictly deterministic and verifiable against the open-source codebase.

---

## 2. Red-Team Cryptographic Audit Matrix

| Audit ID | Threat Class | Naive PoW Vulnerability | `INK-20 V1.0 (BSF-1)` Resolution |
| :--- | :--- | :--- | :--- |
| **INK-01** | **Backward Path Traversal** | Linear/reversible transforms permit $O(2^d)$ backward cone evaluation from output detectors | Non-linear `ChaCha4` ARX rounds + data-dependent memory addressing `idx = A[0] mod 512` + `BLAKE2s-256` finalization prevent reverse traversal |
| **INK-02** | **Time-Memory Tradeoff (TMTO Checkpointing)** | Straight-line scratchpad chains allow storing every $k$-th block ($1/k$ memory footprint) | Step 1 enforces an **Argon2d DAG back-reference** `Dict[Dict[i-1][0] mod i]`, inducing exponential $O(2^d)$ recomputation penalty if memory is truncated below `48 KB` |
| **INK-03** | **Early-Abort Pruning & Hill-Climbing** | Accumulating partial compression metrics leaks early pass/fail signal | Pass condition `uint32_be(Digest[0..3]) <= Target` is evaluated strictly after all `512` fill blocks + `512` folding mutations complete (0 bits of early signal) |
| **INK-04** | **Combinatorial Sub-Proof Reuse $\binom{k}{4}$** | Re-combining $k$ valid sub-nonces yields $\binom{k}{4}$ distinct 4-tuples from $O(k)$ work | `ContextSeed` cryptographically binds `minerMintSeq` (`0, 1, 2, ...`); every accepted mint increments `minerMintSeq`, invalidating all prior sub-nonces |
| **INK-05** | **Mempool Frontrunning & Replay** | MEV searchers copy valid calldata from pending transactions | `ContextSeed` binds `chainId` (`57073`), `deployTxHash`, `deployBlockHash`, `anchorBlockHash`, and `tx.from` (`minerAddress`) |
| **INK-06** | **Lexical JSON Ambiguity** | Whitespace, duplicate keys, or `\uXXXX` escapes cause indexer divergence | Strict byte-level envelope: printable non-whitespace ASCII `[0x21..0x7E]`, backslash `0x5C` forbidden, fixed key order |

---

## 3. Canonical Calldata Envelope

All top-level transactions (`receipt.status == 1`) carrying `tx.input` of length $7 \le B \le 220$ starting with `0x646174613a2c` (`data:,`) are evaluated:

- **Deploy (`to == from`, `value == 0`):**
  ```text
  data:,{"p":"ink-20","op":"deploy","tick":"INKS","max":"21000000","delay":15,"drift":180}
  ```
- **Mint (`to == from`, `value == 0`):**
  ```text
  data:,{"p":"ink-20","op":"mint","tick":"INKS","amt":"2000","anchor":14500120,"cnonce":"<32_LOWERCASE_HEX>"}
  ```
- **Transfer (`to == recipient`, `value == 0`):**
  ```text
  data:,{"p":"ink-20","op":"transfer","tick":"INKS","amt":"5000"}
  ```
- **Corpus Vault Staking (`to == Ink20MarketVault`, `value == 0`, post-100% Mint-Out):**
  ```text
  data:,{"p":"ink-20","op":"stake","tick":"INKS","amt":"10000"}
  data:,{"p":"ink-20","op":"unstake","tick":"INKS","amt":"10000"}
  data:,{"p":"ink-20","op":"ragequit","tick":"INKS","amt":"10000"}
  ```

---

## 4. `$INKS` 4-Epoch Emission & Difficulty Schedule

| Epoch | Supply Interval | Epoch Allocation | Per-Mint Lot (`lim`) | Sub-Proof Difficulty | Target Threshold |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Epoch I** | `0 – 4,200,000` (`0–20%`) | `4,200,000` | `2,000 $INKS` | `115,000` | `37,347` |
| **Epoch II** | `4,200,000 – 10,500,000` (`20–50%`) | `6,300,000` | `1,500 $INKS` | `575,000` | `7,469` |
| **Epoch III** | `10,500,000 – 16,800,000` (`50–80%`) | `6,300,000` | `1,000 $INKS` | `1,600,000` | `2,684` |
| **Epoch IV** | `16,800,000 – 21,000,000` (`80–100%`) | `4,200,000` | `750 $INKS` | `2,650,000` | `1,620` |

### Mining rule activation at Ink block 64,534,193

The table above specifies the original epoch baseline. For accepted mint validation from block 64,534,193 onward:

- A wallet can receive one mint in each block. Further mint inscriptions from that wallet in the same block are rejected, and its mint sequence advances only on a credited mint.
- The anchor block number must be strictly greater than the block number of that wallet's previous accepted mint. The existing anchor drift and genesis delay still apply. The previous mint block is derived from canonical credited settlement history.
- The difficulty multiplier starts at 20. Divide the post-activation block history into sequential, non-overlapping 12-block windows starting at block 64,534,193. At the end of each window, count all credited INKS mint inscriptions in that window. If the count is greater than 12, the next multiplier is the ceiling of the previous multiplier times `min(4, count / 12)`, capped at 256. If the count is less than 6, the next multiplier is the floor of the previous multiplier times 0.75, with a minimum of 20. Otherwise it remains constant.
- At inclusion, use the active epoch's original sub-proof difficulty multiplied by the applicable difficulty multiplier; the target threshold is `floor(2^32 / effectiveDifficulty)`, with a minimum of 1. The four mint lot limits remain as shown in the table.
- Blocks before the activation height are validated under their historical rules when the chain is reindexed. Clients obtain the current threshold and earliest eligible anchor from `/api/mine-context/<address>?tick=INKS`.

### Difficulty adjustment at Ink block 64,537,241

At this block, the adaptive difficulty multiplier resets to 4, and subsequent complete 12-block windows are measured from this new activation height. The minimum multiplier for these later windows is 4; the same increasing/decreasing retarget formula and the 256 maximum remain in effect. Historical difficulty windows before this height retain the earlier minimum of 20.

---

## 5. Orderbook & Staker ETH Yield Flywheel

The market and Corpus Node Staking become available after `minted == 21,000,000` and the owner confirms the one-way `unlockMarket()` transaction:
- **Two-Sided Liquidity:** Fixed-price sell listings (`list` / `unlist` / `buy`) and escrowed ETH collection bids (`placeBid` / `cancelBid` / `fillBid` 1-click Instant Sell).
- **Fee Settlement (`5.00%`):** `95.00%` ETH to seller, `3.00%` protocol treasury fee, and `2.00%` retained on-chain in `totalYieldPoolWei` for active `$INKS` stakers.
- **Owner Withdrawal Powers:** `withdrawYieldPool(to, amountWei)` can withdraw any portion of the available 2% pool, including accrued staker rewards (`0` withdraws the entire available pool). `withdrawUnallocatedYield` uses a signed indexer accounting snapshot and reserves outstanding staker liabilities and subsequent fees. Both affect only the yield pool.
- **Emergency Full Withdrawal:** The owner can call `emergencyWithdrawAll(to)` to transfer the contract's entire ETH balance, including open bids, unpaid escrow and staker rewards. The market pauses and ETH payouts are suspended while there is an emergency funding deficit. `restoreEmergencyFunds()` restores the accounted liabilities, then the owner can call `unpause()` to resume trading. Users depend on the owner to restore funds following an emergency withdrawal.
- **Unbonding Rules:** Standard exit enters a **12-hour unbonding cooldown** (`0%` penalty); emergency Instant Unstake (`ragequit`) returns `85%` immediately and permanently **burns `15%`** of the unstaked `$INKS`.
