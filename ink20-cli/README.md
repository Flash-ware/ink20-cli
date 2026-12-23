# INK-20 Protocol & `$INKS` Multi-Core CLI Miner

Official **INK-20 V1.0** Proof-of-Compression (`BSF-1` Bytecode State Folding) multi-core CPU CLI Miner for **Ink Mainnet (`chainId = 57073`)**.

## `$INKS` Genesis Parameters

| Parameter | Value | Description |
| :--- | :--- | :--- |
| **Ticker** | `INKS` | Genesis INK-20 inscription on Ink Mainnet (`chainId = 57073`) |
| **Max Supply** | `21,000,000` | Hard-capped total supply (`CLAMP_REMAINING` enforced on final mint) |
| **Epoch Schedule** | `2,000 -> 1,500 -> 1,000 -> 750` | 4-Epoch halving + difficulty curve (`18,200` total full-lot mints) |
| **Memory Profile** | `48 KB L1/L2 Cache` | `32 KB` Argon2d-DAG Dictionary + `16 KB` Block Bytecode Frame |
| **Composite Proof** | `4 sub-proofs` | 32-hex strictly ascending `uint32` 4-tuple (`n0 < n1 < n2 < n3`) |
| **Mint Rate** | 1 accepted mint per wallet per block | Applies from Ink block 64,534,193; prior block history is preserved |
| **Adaptive Difficulty** | 4× original baseline, up to 256× | Minimum changed from 20× to 4× at block 64,537,241. Recomputed from completed 12-block windows. The next mint must use an anchor block after the wallet's previous accepted mint. |
| **Market & Vault** | `Unlocks at 100% Mint-Out` | Orderbook, Instant-Sell Bids & 2% ETH Staker Yield Pool with owner withdrawal and emergency recovery powers |

## Quick Start (2 Minutes)

```bash
git clone https://github.com/Flash-ware/ink20-cli.git
cd ink20-cli/ink20-cli
npm install
cp .env.example .env
```

1. **Generate a fresh hot mining wallet:**
   ```bash
   npm run wallet:new
   ```
   Paste the `Private Key` into `.env` (`INK20_PRIVATE_KEY=`) and send `$1-$2` of **Ink ETH** (`Chain ID 57073`) to cover L2 calldata gas.

2. **Verify benchmark & start multi-core mining:**
   ```bash
   npm run bench
   npm run balance
   npm run mine:loop
   ```
