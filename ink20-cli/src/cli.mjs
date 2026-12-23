import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { createPublicClient, createWalletClient, defineChain, formatEther, http, parseGwei } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

// ============================================================================
// Self-Contained INK-20 BSF-1 Core (Bit-for-bit identical to @ink20/protocol)
// ============================================================================

const BLAKE2S_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const SIGMA = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
]);

const EVM_SEED_WORDS = new Uint32Array([
  0x60806040, 0x52348015, 0x61001057, 0x600080fd,
  0x50600436, 0x10610041, 0x57600035, 0x60e01c80,
]);

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function blakeCompress(h, m, tLow, isLast, v) {
  for (let i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = BLAKE2S_IV[i];
  }
  v[12] = (v[12] ^ tLow) >>> 0;
  if (isLast) v[14] = (v[14] ^ 0xffffffff) >>> 0;

  for (let round = 0; round < 10; round++) {
    const sBase = round << 4;
    for (let col = 0; col < 4; col++) {
      const a = col, b = col + 4, c = col + 8, d = col + 12;
      const mx = m[SIGMA[sBase + (col << 1)]];
      const my = m[SIGMA[sBase + (col << 1) + 1]];
      v[a] = (v[a] + v[b] + mx) >>> 0;
      v[d] = rotr32(v[d] ^ v[a], 16) >>> 0;
      v[c] = (v[c] + v[d]) >>> 0;
      v[b] = rotr32(v[b] ^ v[c], 12) >>> 0;
      v[a] = (v[a] + v[b] + my) >>> 0;
      v[d] = rotr32(v[d] ^ v[a], 8) >>> 0;
      v[c] = (v[c] + v[d]) >>> 0;
      v[b] = rotr32(v[b] ^ v[c], 7) >>> 0;
    }
    const dA = [0, 1, 2, 3], dB = [5, 6, 7, 4], dC = [10, 11, 8, 9], dD = [15, 12, 13, 14];
    for (let i = 0; i < 4; i++) {
      const a = dA[i], b = dB[i], c = dC[i], d = dD[i];
      const mx = m[SIGMA[sBase + 8 + (i << 1)]];
      const my = m[SIGMA[sBase + 8 + (i << 1) + 1]];
      v[a] = (v[a] + v[b] + mx) >>> 0;
      v[d] = rotr32(v[d] ^ v[a], 16) >>> 0;
      v[c] = (v[c] + v[d]) >>> 0;
      v[b] = rotr32(v[b] ^ v[c], 12) >>> 0;
      v[a] = (v[a] + v[b] + my) >>> 0;
      v[d] = rotr32(v[d] ^ v[a], 8) >>> 0;
      v[c] = (v[c] + v[d]) >>> 0;
      v[b] = rotr32(v[b] ^ v[c], 7) >>> 0;
    }
  }
  for (let i = 0; i < 8; i++) h[i] = (h[i] ^ v[i] ^ v[i + 8]) >>> 0;
}

function blake2s256WordsLE(input) {
  const h = new Uint32Array(BLAKE2S_IV);
  h[0] = (h[0] ^ 0x01010020) >>> 0;
  const m = new Uint32Array(16);
  const v = new Uint32Array(16);
  const block = new Uint8Array(64);
  let offset = 0;
  while (input.length - offset > 64) {
    for (let i = 0; i < 16; i++) {
      const p = offset + (i << 2);
      m[i] = (input[p] | (input[p + 1] << 8) | (input[p + 2] << 16) | (input[p + 3] << 24)) >>> 0;
    }
    offset += 64;
    blakeCompress(h, m, offset, false, v);
  }
  block.fill(0);
  block.set(input.subarray(offset));
  for (let i = 0; i < 16; i++) {
    const p = i << 2;
    m[i] = (block[p] | (block[p + 1] << 8) | (block[p + 2] << 16) | (block[p + 3] << 24)) >>> 0;
  }
  blakeCompress(h, m, input.length, true, v);
  return h;
}

function chacha4Permute(inp, inOff, out, outOff) {
  const i0 = inp[inOff], i1 = inp[inOff + 1], i2 = inp[inOff + 2], i3 = inp[inOff + 3];
  const i4 = inp[inOff + 4], i5 = inp[inOff + 5], i6 = inp[inOff + 6], i7 = inp[inOff + 7];
  const i8 = inp[inOff + 8], i9 = inp[inOff + 9], i10 = inp[inOff + 10], i11 = inp[inOff + 11];
  const i12 = inp[inOff + 12], i13 = inp[inOff + 13], i14 = inp[inOff + 14], i15 = inp[inOff + 15];
  let x0 = i0, x1 = i1, x2 = i2, x3 = i3, x4 = i4, x5 = i5, x6 = i6, x7 = i7;
  let x8 = i8, x9 = i9, x10 = i10, x11 = i11, x12 = i12, x13 = i13, x14 = i14, x15 = i15;
  for (let dr = 0; dr < 2; dr++) {
    x0 = (x0 + x4) | 0; x12 ^= x0; x12 = (x12 << 16) | (x12 >>> 16);
    x8 = (x8 + x12) | 0; x4 ^= x8; x4 = (x4 << 12) | (x4 >>> 20);
    x0 = (x0 + x4) | 0; x12 ^= x0; x12 = (x12 << 8) | (x12 >>> 24);
    x8 = (x8 + x12) | 0; x4 ^= x8; x4 = (x4 << 7) | (x4 >>> 25);

    x1 = (x1 + x5) | 0; x13 ^= x1; x13 = (x13 << 16) | (x13 >>> 16);
    x9 = (x9 + x13) | 0; x5 ^= x9; x5 = (x5 << 12) | (x5 >>> 20);
    x1 = (x1 + x5) | 0; x13 ^= x1; x13 = (x13 << 8) | (x13 >>> 24);
    x9 = (x9 + x13) | 0; x5 ^= x9; x5 = (x5 << 7) | (x5 >>> 25);

    x2 = (x2 + x6) | 0; x14 ^= x2; x14 = (x14 << 16) | (x14 >>> 16);
    x10 = (x10 + x14) | 0; x6 ^= x10; x6 = (x6 << 12) | (x6 >>> 20);
    x2 = (x2 + x6) | 0; x14 ^= x2; x14 = (x14 << 8) | (x14 >>> 24);
    x10 = (x10 + x14) | 0; x6 ^= x10; x6 = (x6 << 7) | (x6 >>> 25);

    x3 = (x3 + x7) | 0; x15 ^= x3; x15 = (x15 << 16) | (x15 >>> 16);
    x11 = (x11 + x15) | 0; x7 ^= x11; x7 = (x7 << 12) | (x7 >>> 20);
    x3 = (x3 + x7) | 0; x15 ^= x3; x15 = (x15 << 8) | (x15 >>> 24);
    x11 = (x11 + x15) | 0; x7 ^= x11; x7 = (x7 << 7) | (x7 >>> 25);

    x0 = (x0 + x5) | 0; x15 ^= x0; x15 = (x15 << 16) | (x15 >>> 16);
    x10 = (x10 + x15) | 0; x5 ^= x10; x5 = (x5 << 12) | (x5 >>> 20);
    x0 = (x0 + x5) | 0; x15 ^= x0; x15 = (x15 << 8) | (x15 >>> 24);
    x10 = (x10 + x15) | 0; x5 ^= x10; x5 = (x5 << 7) | (x5 >>> 25);

    x1 = (x1 + x6) | 0; x12 ^= x1; x12 = (x12 << 16) | (x12 >>> 16);
    x11 = (x11 + x12) | 0; x6 ^= x11; x6 = (x6 << 12) | (x6 >>> 20);
    x1 = (x1 + x6) | 0; x12 ^= x1; x12 = (x12 << 8) | (x12 >>> 24);
    x11 = (x11 + x12) | 0; x6 ^= x11; x6 = (x6 << 7) | (x6 >>> 25);

    x2 = (x2 + x7) | 0; x13 ^= x2; x13 = (x13 << 16) | (x13 >>> 16);
    x8 = (x8 + x13) | 0; x7 ^= x8; x7 = (x7 << 12) | (x7 >>> 20);
    x2 = (x2 + x7) | 0; x13 ^= x2; x13 = (x13 << 8) | (x13 >>> 24);
    x8 = (x8 + x13) | 0; x7 ^= x8; x7 = (x7 << 7) | (x7 >>> 25);

    x3 = (x3 + x4) | 0; x14 ^= x3; x14 = (x14 << 16) | (x14 >>> 16);
    x9 = (x9 + x14) | 0; x4 ^= x9; x4 = (x4 << 12) | (x4 >>> 20);
    x3 = (x3 + x4) | 0; x14 ^= x3; x14 = (x14 << 8) | (x14 >>> 24);
    x9 = (x9 + x14) | 0; x4 ^= x9; x4 = (x4 << 7) | (x4 >>> 25);
  }
  out[outOff] = (x0 + i0) >>> 0; out[outOff + 1] = (x1 + i1) >>> 0;
  out[outOff + 2] = (x2 + i2) >>> 0; out[outOff + 3] = (x3 + i3) >>> 0;
  out[outOff + 4] = (x4 + i4) >>> 0; out[outOff + 5] = (x5 + i5) >>> 0;
  out[outOff + 6] = (x6 + i6) >>> 0; out[outOff + 7] = (x7 + i7) >>> 0;
  out[outOff + 8] = (x8 + i8) >>> 0; out[outOff + 9] = (x9 + i9) >>> 0;
  out[outOff + 10] = (x10 + i10) >>> 0; out[outOff + 11] = (x11 + i11) >>> 0;
  out[outOff + 12] = (x12 + i12) >>> 0; out[outOff + 13] = (x13 + i13) >>> 0;
  out[outOff + 14] = (x14 + i14) >>> 0; out[outOff + 15] = (x15 + i15) >>> 0;
}

function hexToBytes(hex) {
  const c = hex.replace(/^0x/i, "");
  const out = new Uint8Array(c.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(c.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function writeU64LE(buf, off, valBig) {
  let v = BigInt.asUintN(64, valBig);
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function computeSeedWords(ctx) {
  const buf = new Uint8Array(144);
  const tag = "INK-20:BSF1\0";
  for (let i = 0; i < 12; i++) buf[i] = tag.charCodeAt(i);
  writeU64LE(buf, 12, BigInt(ctx.chainId));
  buf.set(hexToBytes(ctx.deployTxHash), 20);
  buf.set(hexToBytes(ctx.deployBlockHash), 52);
  buf.set(hexToBytes(ctx.anchorBlockHash), 84);
  buf.set(hexToBytes(ctx.minerAddress), 116);
  writeU64LE(buf, 136, BigInt(ctx.minerMintSeq));
  return blake2s256WordsLE(buf);
}

function buildFrame(deployBlockHash, anchorBlockHash) {
  const frame = new Uint32Array(256 * 16);
  const pre = new Uint8Array(76);
  const tag = "INK-20:FRAME";
  for (let i = 0; i < 12; i++) pre[i] = tag.charCodeAt(i);
  pre.set(hexToBytes(deployBlockHash), 12);
  pre.set(hexToBytes(anchorBlockHash), 44);
  const seed = blake2s256WordsLE(pre);
  const tmp = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    tmp[i] = seed[i];
    tmp[i + 8] = EVM_SEED_WORDS[i];
  }
  chacha4Permute(tmp, 0, frame, 0);
  for (let m = 1; m < 256; m++) {
    const prev = (m - 1) << 4;
    for (let k = 0; k < 16; k++) {
      tmp[k] = (frame[prev + k] ^ (((m * 0x9e3779b9) >>> 0) + k)) >>> 0;
    }
    chacha4Permute(tmp, 0, frame, m << 4);
  }
  return frame;
}

function evalSubNonce(seedWords, frame, subNonce, scratch) {
  const { dict, s, acc, folded, mix, blakeH, blakeM, blakeV } = scratch;
  const n = subNonce >>> 0;
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = seedWords[i];
  s[12] = n;
  s[13] = (n ^ 0x9e3779b9) >>> 0;
  s[14] = (seedWords[0] ^ n) >>> 0;
  s[15] = 0x494e4b31;
  chacha4Permute(s, 0, s, 0);

  const f0 = (s[4] & 255) << 4;
  for (let k = 0; k < 16; k++) mix[k] = (s[k] ^ frame[f0 + k]) >>> 0;
  chacha4Permute(mix, 0, dict, 0);

  for (let i = 1; i < 512; i++) {
    const prev = (i - 1) << 4;
    const jOff = ((dict[prev] >>> 0) % i) << 4;
    const fOff = (((dict[prev + 4] ^ i) >>> 0) & 255) << 4;
    for (let k = 0; k < 16; k++) mix[k] = (dict[prev + k] ^ dict[jOff + k] ^ frame[fOff + k]) >>> 0;
    chacha4Permute(mix, 0, dict, i << 4);
  }

  const last = 511 << 4;
  for (let k = 0; k < 16; k++) acc[k] = dict[last + k];

  for (let r = 0; r < 512; r++) {
    const idx = (acc[0] >>> 0) & 511;
    const a4 = acc[4];
    const partner = ((((a4 >>> 7) | (a4 << 25)) >>> 0) ^ r) & 255;
    const idxOff = idx << 4;
    const pOff = partner << 4;
    for (let k = 0; k < 16; k++) mix[k] = (acc[k] ^ dict[idxOff + k] ^ frame[pOff + k]) >>> 0;
    chacha4Permute(mix, 0, folded, 0);
    const mixOff = ((idx ^ 256 ^ partner) & 511) << 4;
    for (let k = 0; k < 16; k++) {
      const fw = folded[k];
      dict[idxOff + k] = (fw ^ dict[mixOff + ((k + 5) & 15)]) >>> 0;
      acc[k] = fw;
    }
  }

  const tailOff = ((acc[15] >>> 0) & 511) << 4;
  for (let i = 0; i < 8; i++) blakeH[i] = BLAKE2S_IV[i];
  blakeH[0] = (blakeH[0] ^ 0x01010020) >>> 0;
  for (let i = 0; i < 16; i++) blakeM[i] = acc[i];
  blakeCompress(blakeH, blakeM, 64, false, blakeV);
  for (let i = 0; i < 16; i++) blakeM[i] = dict[tailOff + i];
  blakeCompress(blakeH, blakeM, 128, true, blakeV);

  const w = blakeH[0];
  return (
    (((w & 0xff) << 24) |
      (((w >>> 8) & 0xff) << 16) |
      (((w >>> 16) & 0xff) << 8) |
      ((w >>> 24) & 0xff)) >>>
    0
  );
}

// ============================================================================
// Worker Thread Loop
// ============================================================================

if (!isMainThread) {
  const { seedWords, frame, workerId, stride, startOffset, threshold } = workerData;
  const scratch = {
    dict: new Uint32Array(512 * 16),
    s: new Uint32Array(16),
    acc: new Uint32Array(16),
    folded: new Uint32Array(16),
    mix: new Uint32Array(16),
    blakeH: new Uint32Array(8),
    blakeM: new Uint32Array(16),
    blakeV: new Uint32Array(16),
  };

  let nonce = (startOffset + workerId) >>> 0;
  let count = 0;
  let best = 0xffffffff;
  let tLast = performance.now();

  while (true) {
    const sc = evalSubNonce(seedWords, frame, nonce, scratch);
    if (sc < best) best = sc;
    if (sc <= threshold) {
      parentPort.postMessage({ type: "HIT", subNonce: nonce, score: sc });
    }
    nonce = (nonce + stride) >>> 0;
    count++;

    if ((count & 1023) === 0) {
      const now = performance.now();
      const dt = (now - tLast) / 1000;
      if (dt >= 1.0) {
        parentPort.postMessage({ type: "STATS", workerId, count, dt, best });
        count = 0;
        tLast = now;
      }
    }
  }
}

// ============================================================================
// Main CLI Entrypoint
// ============================================================================

function loadDotEnv() {
  const envPath = path.resolve(process.cwd(), ".env");
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      const k = trimmed.slice(0, eq).trim();
      const v = trimmed.slice(eq + 1).trim();
      if (!process.env[k]) process.env[k] = v;
    }
  }
}

const inkChain = defineChain({
  id: 57073,
  name: "Ink",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: {
    default: { http: [process.env.INK20_RPC_URL || "https://rpc-gel.inkonchain.com"] },
  },
});

async function mineSingleLot(roundNum) {
  const pk = process.env.INK20_PRIVATE_KEY;
  if (!pk || /^0x0+$/.test(pk)) {
    console.error("Set INK20_PRIVATE_KEY in .env first (run `npm run wallet:new` to generate one).");
    process.exit(1);
  }
  const serverUrl = (process.env.INK20_SERVER_URL || "https://ink20.xyz").replace(/\/$/, "");
  const account = privateKeyToAccount(pk);
  const threads =
    Number(process.env.INK20_THREADS || 0) > 0
      ? Number(process.env.INK20_THREADS)
      : os.cpus().length;

  const getContext = async () => {
    const response = await fetch(`${serverUrl}/api/mine-context/${account.address}?tick=INKS`);
    if (!response.ok) throw new Error(`Server error: ${response.status}`);
    return response.json();
  };
  let ctx = await getContext();
  while (ctx.anchorReady === false && ctx.miningActive && !ctx.exhausted) {
    await new Promise(resolve => setTimeout(resolve, 1200));
    ctx = await getContext();
  }

  if (!ctx.mintOpen || ctx.exhausted) {
    console.log(ctx.exhausted ? "[DONE] $INKS is 100% Minted Out!" : "[WAIT] Mint is not open yet.");
    return false;
  }

  console.log(
    `\n[Round ${roundNum}] Mining ${ctx.lotLimit} $INKS | ${ctx.epochName} | anchor=#${ctx.anchorBlockNumber} | seq=${ctx.minerMintSeq} | threads=${threads}`
  );

  const seedWords = computeSeedWords(ctx);
  const frame = buildFrame(ctx.deployBlockHash, ctx.anchorBlockHash);
  const startOffset = crypto.randomBytes(4).readUInt32LE(0);
  const thisFile = fileURLToPath(import.meta.url);

  let proofMaxScore = 0;
  const cnonce = await new Promise((resolve) => {
    const hits = [];
    const rates = new Map();
    const workers = [];

    const cleanup = () => {
      for (const w of workers) w.terminate();
    };

    for (let i = 0; i < threads; i++) {
      const w = new Worker(thisFile, {
        workerData: {
          seedWords,
          frame,
          workerId: i,
          stride: threads,
          startOffset,
          threshold: ctx.targetThreshold,
        },
      });
      w.on("message", (msg) => {
        if (msg.type === "STATS") {
          rates.set(msg.workerId, msg.count / msg.dt);
          if (msg.workerId === 0) {
            let totalHps = 0;
            for (const r of rates.values()) totalHps += r;
            process.stdout.write(
              `\r  [FOLDING | ${hits.length}/4 locks] ${Math.round(totalHps).toLocaleString()} BSF-1/s | bestScore=${msg.best} (target<=${ctx.targetThreshold})   `
            );
          }
        } else if (msg.type === "HIT") {
          if (!hits.includes(msg.subNonce) && hits.length < 4) {
            hits.push(msg.subNonce);
            proofMaxScore = Math.max(proofMaxScore, msg.score);
            console.log(
              `\n  [LOCK ${hits.length}/4] sub=0x${msg.subNonce.toString(16).padStart(8, "0")} | score=${msg.score}`
            );
            if (hits.length === 4) {
              cleanup();
              hits.sort((a, b) => a - b);
              resolve(hits.map((h) => h.toString(16).padStart(8, "0")).join(""));
            }
          }
        }
      });
      workers.push(w);
    }
  });

  const latest = await getContext();
  if (!latest.mintOpen || latest.epoch !== ctx.epoch || latest.minerMintSeq !== ctx.minerMintSeq ||
      proofMaxScore > latest.targetThreshold || ctx.anchorBlockNumber < Number(latest.earliestAnchorBlock || 0) ||
      latest.anchorBlockNumber - ctx.anchorBlockNumber >= Number(latest.anchorDrift || 180)) {
    console.log("[RETRY] Mining context changed. Refreshing proof before broadcast.");
    return true;
  }
  const ascii = `data:,{"p":"ink-20","op":"mint","tick":"INKS","amt":"${ctx.lotLimit}","anchor":${ctx.anchorBlockNumber},"cnonce":"${cnonce}"}`;
  const hexData = `0x${Buffer.from(ascii, "ascii").toString("hex")}`;

  // Check if server is running in local devnet sandbox vs Ink Mainnet
  const ovRes = await fetch(`${serverUrl}/api/overview`);
  const ov = await ovRes.json();

  if (ov.mode === "devnet") {
    const devRes = await fetch(`${serverUrl}/api/devnet/tx`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        from: account.address,
        to: account.address,
        valueWei: "0",
        inputHex: hexData,
      }),
    });
    const out = await devRes.json();
    console.log(`[DEVNET CONFIRMED] +${out.creditedAmt} $INKS | tx=${out.txHash}`);
    return true;
  }

  const publicClient = createPublicClient({ chain: inkChain, transport: http() });
  const walletClient = createWalletClient({ account, chain: inkChain, transport: http() });

  const feeData = await publicClient.estimateFeesPerGas();
  const maxAllowed = parseGwei(process.env.INK20_MAX_GWEI || "5");
  if (feeData.maxFeePerGas && feeData.maxFeePerGas > maxAllowed) {
    console.log(`[SKIP] Current gas (${feeData.maxFeePerGas}) exceeds INK20_MAX_GWEI`);
    return true;
  }

  const txHash = await walletClient.sendTransaction({
    to: account.address,
    value: 0n,
    data: hexData,
  });
  console.log(`[BROADCAST] tx=${txHash} — waiting for Ink L2 confirmation...`);
  const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
  console.log(`[RECEIPT] Block #${receipt.blockNumber} | ${receipt.status}`);
  // EVM success alone is not a credited INKS mint.
  for (let w = 0; w < 20; w++) {
    const check = await getContext();
    if (check.anchorBlockNumber >= Number(receipt.blockNumber)) {
      if (check.minerMintSeq > ctx.minerMintSeq && receipt.status === "success") {
        console.log(`[APPLIED] +${BigInt(check.availableBalance) - BigInt(ctx.availableBalance)} INKS`);
      } else {
        console.log("[REJECTED] Indexer did not credit the mint.");
      }
      return true;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  console.log("[WAIT] Indexer has not caught up; restart after settlement.");
  return false;
}

async function main() {
  loadDotEnv();
  const cmd = process.argv[2] || "help";

  if (cmd === "wallet:new") {
    const pk = generatePrivateKey();
    const acc = privateKeyToAccount(pk);
    console.log("=== Generated Dedicated INK-20 Hot Mining Wallet ===");
    console.log(`Address     : ${acc.address}`);
    console.log(`Private Key : ${pk}`);
    console.log("\nSave `INK20_PRIVATE_KEY` in `.env` and bridge a tiny amount of ETH on Ink (Chain ID 57073) for gas.");
    return;
  }

  if (cmd === "balance") {
    const pk = process.env.INK20_PRIVATE_KEY;
    if (!pk || /^0x0+$/.test(pk)) {
      console.error("Set INK20_PRIVATE_KEY in .env first.");
      process.exit(1);
    }
    const acc = privateKeyToAccount(pk);
    const serverUrl = (process.env.INK20_SERVER_URL || "https://ink20.xyz").replace(/\/$/, "");
    const publicClient = createPublicClient({ chain: inkChain, transport: http() });
    let ethBal = 0n;
    try {
      ethBal = await publicClient.getBalance({ address: acc.address });
    } catch {
      // offline or devnet
    }
    const balRes = await fetch(`${serverUrl}/api/account/${acc.address}?tick=INKS`);
    const bal = balRes.ok ? await balRes.json() : { available: "0", staked: "0", mintSeq: 0 };
    console.log(`Wallet         : ${acc.address}`);
    console.log(`Ink ETH        : ${formatEther(ethBal)} ETH`);
    console.log(`$INKS Balance  : ${Number(bal.available).toLocaleString()} available | ${Number(bal.staked).toLocaleString()} staked`);
    console.log(`Completed Mints: ${bal.mintSeq}`);
    return;
  }

  if (cmd === "mine") {
    await mineSingleLot(1);
    return;
  }

  if (cmd === "mine:loop") {
    let round = 1;
    while (await mineSingleLot(round++)) {
      // continue until minted out or Ctrl+C
    }
    return;
  }

  if (cmd === "bench") {
    const ctx = {
      chainId: 57073n,
      deployTxHash: "0x1111111111111111111111111111111111111111111111111111111111111111",
      deployBlockHash: "0x2222222222222222222222222222222222222222222222222222222222222222",
      anchorBlockHash: "0x3333333333333333333333333333333333333333333333333333333333333333",
      minerAddress: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      minerMintSeq: 0n,
    };
    const seed = computeSeedWords(ctx);
    const frame = buildFrame(ctx.deployBlockHash, ctx.anchorBlockHash);
    const scratch = {
      dict: new Uint32Array(512 * 16),
      s: new Uint32Array(16),
      acc: new Uint32Array(16),
      folded: new Uint32Array(16),
      mix: new Uint32Array(16),
      blakeH: new Uint32Array(8),
      blakeM: new Uint32Array(16),
      blakeV: new Uint32Array(16),
    };
    const v0 = evalSubNonce(seed, frame, 0, scratch);
    console.log(`[SELF-TEST] Vector nonce=0 -> 0x${v0.toString(16).padStart(8, "0")} (expected 0x1b9a8c3d)`);
    const t0 = performance.now();
    for (let i = 0; i < 15000; i++) evalSubNonce(seed, frame, i, scratch);
    const dt = (performance.now() - t0) / 1000;
    console.log(`Single-Core CPU Speed: ${Math.round(15000 / dt).toLocaleString()} BSF-1/s (${os.cpus().length} logical cores detected)`);
    return;
  }

  console.log("Commands: npm run wallet:new | npm run balance | npm run mine | npm run mine:loop | npm run bench");
}

if (isMainThread) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
