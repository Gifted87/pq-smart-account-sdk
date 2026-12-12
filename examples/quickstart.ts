import { ethers } from "hardhat";
import { PQSmartAccountClient } from "../sdk";

async function main() {
  const [deployer, alice] = await ethers.getSigners();

  // 1. Deploy Verifier, Factory, and EIP-8141/4337 Simulator
  const LeanSPHINCSVerifier = await ethers.getContractFactory("LeanSPHINCSVerifier");
  const leanVerifier = await LeanSPHINCSVerifier.deploy();

  const Sim = await ethers.getContractFactory("FrameEntryPointSim");
  const sim = await Sim.deploy();
  const simAddr = await sim.getAddress();

  const Factory = await ethers.getContractFactory("PQSmartAccountFactory");
  const factory = await Factory.deploy(simAddr, simAddr);

  // 2. Create a Quantum-Resistant Signer & Smart Account Client
  const pqSigner = PQSmartAccountClient.createSigner("lean-sphincs");
  const client = new PQSmartAccountClient({
    signer: pqSigner,
    verifierAddress: await leanVerifier.getAddress(),
    factoryAddress: await factory.getAddress(),
    entryPointAddress: simAddr,
    provider: ethers.provider,
  });

  // 3. Deploy & Fund Account
  const accountAddr = await client.getAddress();
  await factory.createAccount(client.verifierAddress, pqSigner.publicKey, ethers.ZeroHash);
  await deployer.sendTransaction({ to: accountAddr, value: ethers.parseEther("1.0") });
  console.log("Deployed LeanSPHINCS Smart Account at:", accountAddr);

  // 4. Build & Execute an EIP-8141 Frame Transaction
  const network = await ethers.provider.getNetwork();
  const frameTx = await client.buildFrameTransaction({
    sender: accountAddr,
    chainId: network.chainId,
    nonce: await client.getNonce(accountAddr),
    calls: [{ target: alice.address, value: ethers.parseEther("0.2") }],
  });

  console.log(
    `Signed EIP-8141 Frame Tx (${frameTx.tx.frames.length} frames), compressed sig = ${frameTx.compressedSignature.length} bytes`
  );

  await sim.simulateFrameTx(
    accountAddr,
    frameTx.txDigest,
    frameTx.compressedSignature,
    2,
    frameTx.execFrames
  );

  console.log("Frame Transaction executed! Alice balance:", ethers.formatEther(await ethers.provider.getBalance(alice.address)), "ETH");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
