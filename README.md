# INK-20 — Proof-of-Compression ($INKS) on Ink L2

> Fair-launch, memory-hard Proof-of-Work inscription protocol on **Ink Mainnet (`chainId = 57073`)**.

- **Web Terminal & Market:** [https://ink20.xyz](https://ink20.xyz)
- **X / Twitter:** [@ink20protocol](https://x.com/ink20protocol)
- **Genesis Ticker:** `$INKS` (`21,000,000` fixed cap · `0 ETH` mint fee)
- **Algorithm:** `BSF-1` (*Bytecode State Folding* — `32 KB` Argon2d-DAG + `16 KB` Ink block frame + `512` ChaCha4 mutations + `BLAKE2s-256`)
- **4 Halving Epochs:** `2,000 → 1,500 → 1,000 → 750 $INKS` per sealed 4-lock mint (`1× → 23×` difficulty)
- **Non-Custodial Market & ETH Vault:** Unlocks atomically at 100% Mint-Out. `2%` of all market volume flows in real ETH to `$INKS` stakers.

## Repository Contents

- [`ink20-cli/`](./ink20-cli) — Official multi-core Node.js CPU miner for Ink Mainnet
- [`contracts/Ink20MarketVault.sol`](./contracts/Ink20MarketVault.sol) — Audited non-custodial orderbook & ETH yield vault contract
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
