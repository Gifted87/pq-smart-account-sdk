import { ethers } from "ethers";
import { PQSigner } from "../types";

/**
 * 2-of-2 Hybrid ECDSA + Post-Quantum signer matching HybridPQVerifier.sol.
 */
export class HybridSigner implements PQSigner {
  readonly scheme = "hybrid" as const;
  readonly publicKey: Uint8Array;
  private readonly ecdsaWallet: ethers.Wallet | ethers.HDNodeWallet;
  private readonly pqSigner: PQSigner;

  constructor(ecdsaWallet: ethers.Wallet | ethers.HDNodeWallet, pqSigner: PQSigner) {
    this.ecdsaWallet = ecdsaWallet;
    this.pqSigner = pqSigner;

    const addrBytes = ethers.getBytes(ecdsaWallet.address);
    const out = new Uint8Array(20 + pqSigner.publicKey.length);
    out.set(addrBytes, 0);
    out.set(pqSigner.publicKey, 20);
    this.publicKey = out;
  }

  async sign(digest: Uint8Array): Promise<Uint8Array> {
    if (digest.length !== 32) {
      throw new Error(`Expected 32-byte digest, got ${digest.length}`);
    }

    // Raw ECDSA signature over the 32-byte digest (matches ecrecover in HybridPQVerifier.sol)
    const sig = this.ecdsaWallet.signingKey.sign(digest);
    const ecdsaBytes = new Uint8Array(65);
    ecdsaBytes.set(ethers.getBytes(sig.r), 0);
    ecdsaBytes.set(ethers.getBytes(sig.s), 32);
    ecdsaBytes[64] = sig.v;

    const pqSig = await this.pqSigner.sign(digest);
    const combined = new Uint8Array(65 + pqSig.length);
    combined.set(ecdsaBytes, 0);
    combined.set(pqSig, 65);
    return combined;
  }
}
