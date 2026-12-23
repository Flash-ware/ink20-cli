# INK-20 — Proof-of-Compression ($INKS) on Ink L2

> Fair-launch, memory-hard Proof-of-Work inscription protocol on **Ink Mainnet (`chainId = 57073`)**.

- **Web Terminal & Market:** [https://ink20.xyz](https://ink20.xyz)
- **X / Twitter:** [@ink20protocol](https://x.com/ink20protocol)
- **Genesis Ticker:** `$INKS` (`21,000,000` fixed cap · `0 ETH` mint fee)
- **Algorithm:** `BSF-1` (*Bytecode State Folding* — `32 KB` Argon2d-DAG + `16 KB` Ink block frame + `512` ChaCha4 mutations + `BLAKE2s-256`)
- **4 Halving Epochs:** `2,000 → 1,500 → 1,000 → 750 $INKS` per sealed 4-lock mint. Adaptive difficulty began at 20× the original epoch baseline at block 64,534,193, then reset to a minimum of 4× at block 64,537,241. Difficulty continues to adjust to recent accepted mint activity.
- **Mining rate:** One credited mint per wallet per block, with the next proof anchored to a block strictly after that wallet's previous accepted mint.
- **Market & ETH Vault:** The owner unlocks trading after 100% mint-out. `2%` of market volume funds staker yield. The owner can withdraw the yield pool or the entire vault balance (including user escrow) in an emergency. See the contract and specification for recovery conditions.

## Ink Mainnet Deployment

| Component | Ink Explorer |
|---|---|
| Market Vault | [`0xc86e4c08d59e50b385f7d3e724a8f7d8dc7ed1df`](https://explorer.inkonchain.com/address/0xc86e4c08d59e50b385f7d3e724a8f7d8dc7ed1df) |
| Canonical Genesis | [`0xdbdddba22b423ffdb216de5048694a18ddb1fa00c6da6186d95bb2c11790d107`](https://explorer.inkonchain.com/tx/0xdbdddba22b423ffdb216de5048694a18ddb1fa00c6da6186d95bb2c11790d107) |
| Genesis deployer / vault owner | [`0x5DeB0e684121C17c1CDdc4ec142FeA3B3be657CB`](https://explorer.inkonchain.com/address/0x5DeB0e684121C17c1CDdc4ec142FeA3B3be657CB) |

Genesis was inscribed at block `64474210` with mining paused. Mining becomes available through an explicit owner transaction after the genesis delay.

## Repository Contents

- [`ink20-cli/`](./ink20-cli) — Official multi-core Node.js CPU miner for Ink Mainnet
- [`contracts/Ink20MarketVault.sol`](./contracts/Ink20MarketVault.sol) — Orderbook & ETH yield vault contract with owner withdrawal powers
- [`docs/SPEC-V1.0.md`](./docs/SPEC-V1.0.md) — Formal protocol specification & red-team audit matrix

## Quick Start (CPU CLI Miner)

```bash
git clone https://github.com/Flash-ware/ink20-cli.git
cd ink20-cli/ink20-cli
npm install
cp .env.example .env
npm run wallet:new
# Paste private key into .env & fund with ~$0.50 of Ink ETH for sub-cent L2 gas
npm run mine:loop
```
