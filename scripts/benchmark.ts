import { ethers } from "hardhat";
import {
  LeanSPHINCSSigner,
  LatticeSigner,
  HybridSigner,
  compressSignature,
  estimateCalldataGas,
} from "../sdk";

async function main() {
  const LeanSPHINCSVerifier = await ethers.getContractFactory("LeanSPHINCSVerifier");
  const leanVerifier = await LeanSPHINCSVerifier.deploy();

  const LatticeVerifier = await ethers.getContractFactory("LatticeVerifier");
  const latticeVerifier = await LatticeVerifier.deploy(ethers.ZeroAddress);

  const HybridPQVerifier = await ethers.getContractFactory("HybridPQVerifier");
  const hybridVerifier = await HybridPQVerifier.deploy(await leanVerifier.getAddress());

  const digest = ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("PQ Benchmark Digest")));

  const leanSigner = LeanSPHINCSSigner.generate();
  const latticeSigner = LatticeSigner.generate();
  const hybridSigner = new HybridSigner(ethers.Wallet.createRandom(), leanSigner);

  const cases = [
    { name: "LeanSPHINCS (Keccak-256)", signer: leanSigner, verifier: leanVerifier },
    { name: "Lattice (ML-DSA-Compact)", signer: latticeSigner, verifier: latticeVerifier },
    { name: "Hybrid (ECDSA + LeanSPHINCS)", signer: hybridSigner, verifier: hybridVerifier },
  ];

  console.log("\n=== Post-Quantum Smart Account SDK Benchmarks ===\n");
  console.log(
    "Scheme".padEnd(30),
    "PubKey(B)".padEnd(11),
    "RawSig(B)".padEnd(11),
    "CompSig(B)".padEnd(12),
    "CalldataGas".padEnd(13),
    "VerifyGas"
  );
  console.log("-".repeat(92));

  for (const c of cases) {
    const rawSig = await c.signer.sign(digest);
    const compSig = compressSignature(rawSig);
    const calldataGas = estimateCalldataGas(compSig);
    const verifyGas = await c.verifier.verify.estimateGas(digest, rawSig, c.signer.publicKey);

    console.log(
      c.name.padEnd(30),
      String(c.signer.publicKey.length).padEnd(11),
      String(rawSig.length).padEnd(11),
      String(compSig.length).padEnd(12),
      String(calldataGas).padEnd(13),
      String(verifyGas)
    );
  }
  console.log("");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
