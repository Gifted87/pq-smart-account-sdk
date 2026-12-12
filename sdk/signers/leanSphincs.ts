import { keccak_256 } from "@noble/hashes/sha3";
import { randomBytes } from "crypto";
import { PQKeyPair, PQSigner } from "../types";

const N = 32;
const FORS_K = 6;
const FORS_A = 4;
const FORS_LEAVES = 1 << FORS_A; // 16
const WOTS_LEN = 67;
const TREE_H = 4;
const TREE_LEAVES = 1 << TREE_H; // 16

function u32be(val: number): Uint8Array {
  const b = new Uint8Array(4);
  b[0] = (val >>> 24) & 0xff;
  b[1] = (val >>> 16) & 0xff;
  b[2] = (val >>> 8) & 0xff;
  b[3] = val & 0xff;
  return b;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function h(...parts: Uint8Array[]): Uint8Array {
  return keccak_256(concat(...parts));
}

function wotsChain(
  pkSeed: Uint8Array,
  layer: number,
  treeIdx: number,
  chainIdx: number,
  startStep: number,
  steps: number,
  input: Uint8Array
): Uint8Array {
  let val = input;
  for (let s = startStep; s < startStep + steps; s++) {
    val = h(
      new Uint8Array([0x04]),
      pkSeed,
      new Uint8Array([layer]),
      u32be(treeIdx),
      new Uint8Array([chainIdx, s]),
      val
    );
  }
  return val;
}

function computeWotsLeaf(
  skSeed: Uint8Array,
  pkSeed: Uint8Array,
  layer: number,
  treeIdx: number
): Uint8Array {
  const wotsPkParts = new Uint8Array(WOTS_LEN * N);
  for (let k = 0; k < WOTS_LEN; k++) {
    const sk = h(
      new Uint8Array([0x10]),
      skSeed,
      new Uint8Array([layer]),
      u32be(treeIdx),
      new Uint8Array([k])
    );
    const pkPart = wotsChain(pkSeed, layer, treeIdx, k, 0, 15, sk);
    wotsPkParts.set(pkPart, k * N);
  }
  return h(new Uint8Array([0x05]), pkSeed, new Uint8Array([layer]), u32be(treeIdx), wotsPkParts);
}

function buildMerkleTree(
  skSeed: Uint8Array,
  pkSeed: Uint8Array,
  layer: number
): { root: Uint8Array; layers: Uint8Array[][] } {
  const layers: Uint8Array[][] = [];
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < TREE_LEAVES; i++) {
    leaves.push(computeWotsLeaf(skSeed, pkSeed, layer, i));
  }
  layers.push(leaves);

  let current = leaves;
  for (let lvl = 0; lvl < TREE_H; lvl++) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < current.length; i += 2) {
      next.push(
        h(
          new Uint8Array([0x06]),
          pkSeed,
          new Uint8Array([layer, lvl]),
          current[i],
          current[i + 1]
        )
      );
    }
    layers.push(next);
    current = next;
  }

  return { root: current[0], layers };
}

function signWotsAndMerkle(
  skSeed: Uint8Array,
  pkSeed: Uint8Array,
  layer: number,
  treeIdx: number,
  msgHash: Uint8Array,
  treeLayers: Uint8Array[][]
): { sigBytes: Uint8Array; root: Uint8Array } {
  const msgNibbles = new Uint8Array(WOTS_LEN);
  let csum = 0;
  for (let j = 0; j < 32; j++) {
    const hi = msgHash[j] >> 4;
    const lo = msgHash[j] & 0x0f;
    msgNibbles[2 * j] = hi;
    msgNibbles[2 * j + 1] = lo;
    csum += (15 - hi) + (15 - lo);
  }
  msgNibbles[64] = (csum >> 8) & 0x0f;
  msgNibbles[65] = (csum >> 4) & 0x0f;
  msgNibbles[66] = csum & 0x0f;

  const parts: Uint8Array[] = [];
  for (let k = 0; k < WOTS_LEN; k++) {
    const sk = h(
      new Uint8Array([0x10]),
      skSeed,
      new Uint8Array([layer]),
      u32be(treeIdx),
      new Uint8Array([k])
    );
    parts.push(wotsChain(pkSeed, layer, treeIdx, k, 0, msgNibbles[k], sk));
  }

  let mIdx = treeIdx;
  for (let lvl = 0; lvl < TREE_H; lvl++) {
    parts.push(treeLayers[lvl][mIdx ^ 1]);
    mIdx >>= 1;
  }

  return {
    sigBytes: concat(...parts),
    root: treeLayers[TREE_H][0],
  };
}

/**
 * Pure TypeScript LeanSPHINCS Hypertree signer (32-byte public key, 5,568-byte signature)
 * matching LeanSPHINCSVerifier.sol byte-for-byte.
 */
export class LeanSPHINCSSigner implements PQSigner {
  readonly scheme = "lean-sphincs" as const;
  readonly publicKey: Uint8Array; // 32 bytes: keccak256(pkSeed || topRoot)
  private readonly pkSeed: Uint8Array;
  private readonly skSeed: Uint8Array;
  private readonly topLayers: Uint8Array[][];

  private constructor(
    skSeed: Uint8Array,
    pkSeed: Uint8Array,
    pkCommitment: Uint8Array,
    topLayers: Uint8Array[][]
  ) {
    this.skSeed = skSeed;
    this.pkSeed = pkSeed;
    this.publicKey = pkCommitment;
    this.topLayers = topLayers;
  }

  static generate(seed?: Uint8Array): LeanSPHINCSSigner {
    const master = seed ?? new Uint8Array(randomBytes(64));
    const skSeed = master.length >= 32 ? master.slice(0, 32) : h(master, new Uint8Array([0x01]));
    const pkSeed = master.length >= 64 ? master.slice(32, 64) : h(master, new Uint8Array([0x02]));

    // Build top hypertree layer (layer 1)
    const { root: topRoot, layers: topLayers } = buildMerkleTree(skSeed, pkSeed, 1);
    const pkCommitment = h(pkSeed, topRoot);
    return new LeanSPHINCSSigner(skSeed, pkSeed, pkCommitment, topLayers);
  }

  exportKeyPair(): PQKeyPair {
    return {
      scheme: this.scheme,
      publicKey: this.publicKey,
      secretKey: concat(this.skSeed, this.pkSeed),
    };
  }

  async sign(digest: Uint8Array): Promise<Uint8Array> {
    if (digest.length !== 32) {
      throw new Error(`Expected 32-byte digest, got ${digest.length}`);
    }

    // 1. Deterministic randomizer R and randomized message hash
    const r = h(new Uint8Array([0x20]), this.skSeed, digest);
    const hMsg = h(r, this.pkSeed, this.publicKey, digest);

    const rawIdx0 = ((hMsg[0] << 24) | (hMsg[1] << 16) | (hMsg[2] << 8) | hMsg[3]) >>> 0;
    const rawIdx1 = ((hMsg[4] << 24) | (hMsg[5] << 16) | (hMsg[6] << 8) | hMsg[7]) >>> 0;
    const treeIdx0 = rawIdx0 % TREE_LEAVES;
    const treeIdx1 = rawIdx1 % TREE_LEAVES;

    const sigParts: Uint8Array[] = [r, this.pkSeed];
    const forsRoots: Uint8Array[] = [];

    // 2. FORS signature (6 trees of height 4)
    for (let i = 0; i < FORS_K; i++) {
      const forsIdx = hMsg[8 + i] & 0x0f;
      const forsSkVals: Uint8Array[] = [];
      const forsLeaves: Uint8Array[] = [];

      for (let j = 0; j < FORS_LEAVES; j++) {
        const skVal = h(
          new Uint8Array([0x11]),
          this.skSeed,
          new Uint8Array([0]),
          u32be(treeIdx0),
          new Uint8Array([i, j])
        );
        forsSkVals.push(skVal);
        forsLeaves.push(
          h(
            new Uint8Array([0x01]),
            this.pkSeed,
            new Uint8Array([0]),
            u32be(treeIdx0),
            new Uint8Array([i, j]),
            skVal
          )
        );
      }

      sigParts.push(forsSkVals[forsIdx]);
      let layer = forsLeaves;
      let idx = forsIdx;
      for (let lvl = 0; lvl < FORS_A; lvl++) {
        sigParts.push(layer[idx ^ 1]);
        const nextLayer: Uint8Array[] = [];
        for (let p = 0; p < layer.length; p += 2) {
          nextLayer.push(
            h(new Uint8Array([0x02]), this.pkSeed, new Uint8Array([i, lvl]), layer[p], layer[p + 1])
          );
        }
        layer = nextLayer;
        idx >>= 1;
      }
      forsRoots.push(layer[0]);
    }

    const forsPk = h(new Uint8Array([0x03]), this.pkSeed, ...forsRoots);

    // 3. Hypertree Layer 0 (signs forsPk)
    const { layers: layer0Trees } = buildMerkleTree(this.skSeed, this.pkSeed, 0);
    const layer0 = signWotsAndMerkle(this.skSeed, this.pkSeed, 0, treeIdx0, forsPk, layer0Trees);
    sigParts.push(layer0.sigBytes);

    // 4. Hypertree Layer 1 (signs layer0.root)
    const layer1 = signWotsAndMerkle(
      this.skSeed,
      this.pkSeed,
      1,
      treeIdx1,
      layer0.root,
      this.topLayers
    );
    sigParts.push(layer1.sigBytes);

    return concat(...sigParts);
  }
}
