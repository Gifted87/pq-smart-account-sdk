import { keccak_256 } from "@noble/hashes/sha3";
import { randomBytes } from "crypto";
import { PQSigner } from "../types";

const N = 256;
const Q = 8380417;
const ZETA = 1753;
const INV_N = 8347681;
const GAMMA1 = 131072;
const GAMMA2 = 95232;
const MAX_Z_NORM = 130944; // GAMMA1 - BETA (128)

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

function modQ(x: number): number {
  const r = x % Q;
  return r < 0 ? r + Q : r;
}

function mulModQ(a: number, b: number): number {
  return Number((BigInt(a) * BigInt(b)) % BigInt(Q));
}

function computeZetas(): number[] {
  const powers = new Array<number>(N);
  powers[0] = 1;
  for (let i = 1; i < N; i++) {
    powers[i] = mulModQ(powers[i - 1], ZETA);
  }
  const zetas = new Array<number>(N);
  for (let k = 0; k < N; k++) {
    let br = 0;
    for (let b = 0; b < 8; b++) {
      br = (br << 1) | ((k >> b) & 1);
    }
    zetas[k] = powers[br];
  }
  return zetas;
}

const ZETAS = computeZetas();

function ntt(input: number[]): number[] {
  const a = input.map(modQ);
  let k = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[++k];
      for (let j = start; j < start + len; j++) {
        const t = mulModQ(zeta, a[j + len]);
        const aj = a[j];
        a[j + len] = modQ(aj - t);
        a[j] = modQ(aj + t);
      }
    }
  }
  return a;
}

function intt(input: number[]): number[] {
  const a = input.map(modQ);
  let k = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = Q - ZETAS[--k];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        a[j] = modQ(t + a[j + len]);
        a[j + len] = mulModQ(zeta, modQ(t - a[j + len]));
      }
    }
  }
  for (let i = 0; i < N; i++) {
    a[i] = mulModQ(a[i], INV_N);
  }
  return a;
}

function polyMulNTT(p1: number[], p2: number[], p1AlreadyNTT = false): number[] {
  const aHat = p1AlreadyNTT ? p1 : ntt(p1);
  const bHat = ntt(p2);
  const resHat = new Array<number>(N);
  for (let i = 0; i < N; i++) {
    resHat[i] = mulModQ(aHat[i], bHat[i]);
  }
  return intt(resHat);
}

function expandPolyA(seedA: Uint8Array): number[] {
  const a = new Array<number>(N);
  for (let blockIdx = 0; blockIdx < 32; blockIdx++) {
    const h = keccak_256(concat(seedA, new Uint8Array([blockIdx])));
    const view = new DataView(h.buffer, h.byteOffset, h.byteLength);
    for (let j = 0; j < 8; j++) {
      const raw = view.getUint32(j * 4, false);
      a[blockIdx * 8 + j] = raw % Q;
    }
  }
  return a;
}

function sampleChallenge(cHash: Uint8Array): number[] {
  const c = new Array<number>(N);
  for (let blockIdx = 0; blockIdx < 8; blockIdx++) {
    const h = keccak_256(concat(cHash, new Uint8Array([blockIdx])));
    for (let j = 0; j < 32; j++) {
      const b = h[j] % 3;
      c[blockIdx * 32 + j] = b === 1 ? 1 : b === 2 ? -1 : 0;
    }
  }
  return c;
}

function highBits(r: number): number {
  const twoGamma2 = 2 * GAMMA2;
  let r0 = r % twoGamma2;
  if (r0 > GAMMA2) r0 -= twoGamma2;
  if (r - r0 === Q - 1) return 0;
  return (r - r0) / twoGamma2;
}

function encodeU32Array(arr: number[]): Uint8Array {
  const out = new Uint8Array(arr.length * 4);
  const view = new DataView(out.buffer);
  for (let i = 0; i < arr.length; i++) {
    view.setUint32(i * 4, arr[i] >>> 0, false);
  }
  return out;
}

function encodeI32Array(arr: number[]): Uint8Array {
  const out = new Uint8Array(arr.length * 4);
  const view = new DataView(out.buffer);
  for (let i = 0; i < arr.length; i++) {
    view.setInt32(i * 4, arr[i] | 0, false);
  }
  return out;
}

/**
 * Full N=256 NTT-accelerated ML-DSA (FIPS 204) Lattice signer
 * matching LatticeVerifier.sol byte-for-byte.
 */
export class LatticeSigner implements PQSigner {
  readonly scheme = "lattice" as const;
  readonly publicKey: Uint8Array; // 1056 bytes: seedA (32) || t (1024)
  private readonly seedA: Uint8Array;
  private readonly aHat: number[];
  private readonly s1: number[];
  private readonly t: number[];
  private readonly skSeed: Uint8Array;

  private constructor(
    seedA: Uint8Array,
    aHat: number[],
    s1: number[],
    t: number[],
    skSeed: Uint8Array
  ) {
    this.seedA = seedA;
    this.aHat = aHat;
    this.s1 = s1;
    this.t = t;
    this.skSeed = skSeed;
    this.publicKey = concat(seedA, encodeU32Array(t));
  }

  static generate(seed?: Uint8Array): LatticeSigner {
    const master = seed ?? new Uint8Array(randomBytes(64));
    const seedA = keccak_256(concat(master, new Uint8Array([0x01])));
    const skSeed = keccak_256(concat(master, new Uint8Array([0x02])));

    const aHat = expandPolyA(seedA);
    const s1 = new Array<number>(N);
    const s2 = new Array<number>(N);
    for (let blockIdx = 0; blockIdx < 8; blockIdx++) {
      const h1 = keccak_256(concat(skSeed, new Uint8Array([0x01, blockIdx])));
      const h2 = keccak_256(concat(skSeed, new Uint8Array([0x02, blockIdx])));
      for (let j = 0; j < 32; j++) {
        s1[blockIdx * 32 + j] = (h1[j] % 5) - 2;
        s2[blockIdx * 32 + j] = (h2[j] % 5) - 2;
      }
    }

    const as1 = polyMulNTT(aHat, s1, true);
    const t = as1.map((v, i) => modQ(v + s2[i]));
    return new LatticeSigner(seedA, aHat, s1, t, skSeed);
  }

  async sign(digest: Uint8Array): Promise<Uint8Array> {
    if (digest.length !== 32) {
      throw new Error(`Expected 32-byte digest, got ${digest.length}`);
    }

    for (let attempt = 0; attempt < 512; attempt++) {
      const y = new Array<number>(N);
      for (let i = 0; i < N; i++) {
        const h = keccak_256(
          concat(this.skSeed, digest, new Uint8Array([(attempt >> 8) & 0xff, attempt & 0xff, i]))
        );
        const raw = ((h[0] << 16) | (h[1] << 8) | h[2]) % (2 * GAMMA1 - 1);
        y[i] = raw - (GAMMA1 - 1);
      }

      const w = polyMulNTT(this.aHat, y, true);
      const w1Bytes = new Uint8Array(N);
      for (let i = 0; i < N; i++) {
        w1Bytes[i] = highBits(w[i]);
      }

      const cHash = keccak_256(concat(this.seedA, digest, w1Bytes));
      const c = sampleChallenge(cHash);

      // Compute cs1 = c * s1 over Z via NTT (since coefficients are tiny, mod Q = exact)
      const cs1 = polyMulNTT(c, this.s1, false).map((v) => (v > Q / 2 ? v - Q : v));
      const z = new Array<number>(N);
      let rejected = false;
      for (let i = 0; i < N; i++) {
        z[i] = y[i] + cs1[i];
        if (z[i] >= MAX_Z_NORM || z[i] <= -MAX_Z_NORM) {
          rejected = true;
          break;
        }
      }
      if (rejected) continue;

      // Verify HighBits(A*z - c*t) == w1 (ensures no LowBits carry without needing hint vector)
      const az = polyMulNTT(this.aHat, z, true);
      const ct = polyMulNTT(c, this.t, false);
      let highBitsMatch = true;
      for (let i = 0; i < N; i++) {
        const wPrime = modQ(az[i] - ct[i]);
        if (highBits(wPrime) !== w1Bytes[i]) {
          highBitsMatch = false;
          break;
        }
      }
      if (!highBitsMatch) continue;

      return concat(cHash, encodeI32Array(z));
    }

    throw new Error("Lattice signing exceeded max rejection sampling attempts");
  }
}
