import { expect } from "chai";
import { ethers } from "hardhat";
import {
  PQSmartAccountClient,
  LeanSPHINCSSigner,
  LatticeSigner,
  HybridSigner,
  UserOpBuilder,
  compressSignature,
  decompressSignature,
} from "../sdk";

describe("Post-Quantum Smart Account SDK", function () {
  async function deployFixture() {
    const [deployer, recipient] = await ethers.getSigners();

    const LeanSPHINCSVerifier = await ethers.getContractFactory("LeanSPHINCSVerifier");
    const leanVerifier = await LeanSPHINCSVerifier.deploy();

    const LatticeVerifier = await ethers.getContractFactory("LatticeVerifier");
    const latticeVerifier = await LatticeVerifier.deploy(ethers.ZeroAddress);

    const HybridPQVerifier = await ethers.getContractFactory("HybridPQVerifier");
    const hybridVerifier = await HybridPQVerifier.deploy(await leanVerifier.getAddress());

    const FrameEntryPointSim = await ethers.getContractFactory("FrameEntryPointSim");
    const sim = await FrameEntryPointSim.deploy();

    const Factory = await ethers.getContractFactory("PQSmartAccountFactory");
    const simAddr = await sim.getAddress();
    const factory = await Factory.deploy(simAddr, simAddr);

    return {
      deployer,
      recipient,
      leanVerifier,
      latticeVerifier,
      hybridVerifier,
      sim,
      factory,
    };
  }

  describe("Signature Compression Codec", function () {
    it("round-trips sparse and dense payloads matching on-chain decompressor", async function () {
      const sparse = new Uint8Array(120);
      sparse[0] = 0x42;
      sparse[60] = 0x99;
      sparse[119] = 0x01;

      const compressed = compressSignature(sparse);
      expect(compressed.length).to.be.lessThan(sparse.length);
      expect(decompressSignature(compressed)).to.deep.equal(sparse);

      const dense = new Uint8Array(64);
      for (let i = 0; i < 64; i++) dense[i] = (i + 1) & 0xff;
      const denseEncoded = compressSignature(dense);
      expect(denseEncoded[0]).to.equal(0x00); // falls back to uncompressed
      expect(decompressSignature(denseEncoded)).to.deep.equal(dense);
    });
  });

  describe("PQ Verifiers (TS Signer <-> Solidity Verifier)", function () {
    it("verifies LeanSPHINCS signatures on-chain and rejects tampered inputs", async function () {
      const { leanVerifier } = await deployFixture();
      const signer = LeanSPHINCSSigner.generate();
      const digest = ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("EIP-8141 LeanSPHINCS")));

      const sig = await signer.sign(digest);
      expect(signer.publicKey.length).to.equal(32);
      expect(sig.length).to.equal(5568);
      expect(await leanVerifier.verify(digest, sig, signer.publicKey)).to.equal(true);

      // Tamper digest
      const badDigest = new Uint8Array(digest);
      badDigest[0] ^= 0xff;
      expect(await leanVerifier.verify(badDigest, sig, signer.publicKey)).to.equal(false);

      // Tamper signature
      const badSig = new Uint8Array(sig);
      badSig[100] ^= 0x01;
      expect(await leanVerifier.verify(digest, badSig, signer.publicKey)).to.equal(false);
    });

    it("verifies Lattice (ML-DSA-compact) signatures on-chain and rejects tampered inputs", async function () {
      const { latticeVerifier } = await deployFixture();
      const signer = LatticeSigner.generate();
      const digest = ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("EIP-8141 Lattice")));

      const sig = await signer.sign(digest);
      expect(signer.publicKey.length).to.equal(1056);
      expect(sig.length).to.equal(1056);
      expect(await latticeVerifier.verify(digest, sig, signer.publicKey)).to.equal(true);

      const badSig = new Uint8Array(sig);
      badSig[40] ^= 0x80;
      expect(await latticeVerifier.verify(digest, badSig, signer.publicKey)).to.equal(false);
    });

    it("verifies Hybrid ECDSA+LeanSPHINCS signatures on-chain", async function () {
      const { hybridVerifier } = await deployFixture();
      const wallet = ethers.Wallet.createRandom();
      const pq = LeanSPHINCSSigner.generate();
      const hybrid = new HybridSigner(wallet, pq);

      const digest = ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("EIP-8141 Hybrid")));
      const sig = await hybrid.sign(digest);
      expect(await hybridVerifier.verify(digest, sig, hybrid.publicKey)).to.equal(true);

      // Corrupt ECDSA portion
      const badSig = new Uint8Array(sig);
      badSig[10] ^= 0x01;
      expect(await hybridVerifier.verify(digest, badSig, hybrid.publicKey)).to.equal(false);
    });
  });

  describe("PQSmartAccount End-to-End (EIP-8141 & ERC-4337)", function () {
    it("executes an EIP-8141 Frame Transaction and ERC-1271 check with LeanSPHINCS", async function () {
      const { deployer, recipient, leanVerifier, sim, factory } = await deployFixture();
      const signer = LeanSPHINCSSigner.generate();
      const verifierAddr = await leanVerifier.getAddress();
      const factoryAddr = await factory.getAddress();
      const simAddr = await sim.getAddress();

      const predicted = await factory.computeAddress(verifierAddr, signer.publicKey, ethers.ZeroHash);
      await factory.createAccount(verifierAddr, signer.publicKey, ethers.ZeroHash);

      // Fund smart account
      await deployer.sendTransaction({ to: predicted, value: ethers.parseEther("1.0") });

      const client = new PQSmartAccountClient({
        signer,
        verifierAddress: verifierAddr,
        factoryAddress: factoryAddr,
        entryPointAddress: simAddr,
        provider: ethers.provider,
      });

      const network = await ethers.provider.getNetwork();
      const nonce = await client.getNonce(predicted);
      const built = await client.buildFrameTransaction({
        sender: predicted,
        chainId: network.chainId,
        nonce,
        calls: [{ target: recipient.address, value: ethers.parseEther("0.25") }],
      });

      expect(built.rawTx.startsWith("0x06")).to.equal(true);
      const decodedRlp = ethers.decodeRlp("0x" + built.rawTx.slice(4)) as unknown[];
      expect(decodedRlp.length).to.equal(6);

      const balBefore = await ethers.provider.getBalance(recipient.address);
      await sim.simulateFrameTx(
        predicted,
        built.txDigest,
        built.compressedSignature,
        2,
        built.execFrames
      );
      const balAfter = await ethers.provider.getBalance(recipient.address);
      expect(balAfter - balBefore).to.equal(ethers.parseEther("0.25"));

      // Verify ERC-1271 isValidSignature
      const account = await ethers.getContractAt("PQSmartAccount", predicted);
      const msgHash = ethers.keccak256(ethers.toUtf8Bytes("Sign in with PQ Ethereum"));
      const rawSig = await signer.sign(ethers.getBytes(msgHash));
      const compressedSig = compressSignature(rawSig);
      expect(await account.isValidSignature(msgHash, compressedSig)).to.equal("0x1626ba7e");
    });

    it("executes an ERC-4337 UserOperation with LatticeVerifier", async function () {
      const { deployer, recipient, latticeVerifier, sim, factory } = await deployFixture();
      const signer = LatticeSigner.generate();
      const verifierAddr = await latticeVerifier.getAddress();
      const factoryAddr = await factory.getAddress();
      const simAddr = await sim.getAddress();

      const predicted = await factory.computeAddress(verifierAddr, signer.publicKey, ethers.ZeroHash);
      await factory.createAccount(verifierAddr, signer.publicKey, ethers.ZeroHash);
      await deployer.sendTransaction({ to: predicted, value: ethers.parseEther("1.0") });

      const client = new PQSmartAccountClient({
        signer,
        verifierAddress: verifierAddr,
        factoryAddress: factoryAddr,
        entryPointAddress: simAddr,
        provider: ethers.provider,
      });

      const network = await ethers.provider.getNetwork();
      const nonce = await client.getNonce(predicted);
      const { userOp, userOpHash } = await client.buildUserOperation({
        sender: predicted,
        chainId: network.chainId,
        nonce,
        target: recipient.address,
        value: ethers.parseEther("0.1"),
      });

      // Ensure recomputed ERC-4337 EntryPoint hash matches signed userOpHash
      expect(UserOpBuilder.computeUserOpHash(userOp, simAddr, network.chainId)).to.equal(userOpHash);

      const balBefore = await ethers.provider.getBalance(recipient.address);
      await sim.handleUserOp(userOp, userOpHash);
      const balAfter = await ethers.provider.getBalance(recipient.address);
      expect(balAfter - balBefore).to.equal(ethers.parseEther("0.1"));
    });

    it("hot-swaps verifier from Hybrid to LeanSPHINCS via authenticated frame tx", async function () {
      const { leanVerifier, hybridVerifier, sim, factory } = await deployFixture();
      const wallet = ethers.Wallet.createRandom();
      const pq1 = LeanSPHINCSSigner.generate();
      const hybridSigner = new HybridSigner(wallet, pq1);

      const hybridAddr = await hybridVerifier.getAddress();
      const leanAddr = await leanVerifier.getAddress();
      const factoryAddr = await factory.getAddress();
      const simAddr = await sim.getAddress();

      const accountAddr = await factory.computeAddress(hybridAddr, hybridSigner.publicKey, ethers.ZeroHash);
      await factory.createAccount(hybridAddr, hybridSigner.publicKey, ethers.ZeroHash);

      const client = new PQSmartAccountClient({
        signer: hybridSigner,
        verifierAddress: hybridAddr,
        factoryAddress: factoryAddr,
        entryPointAddress: simAddr,
        provider: ethers.provider,
      });

      // Rotate to pure LeanSPHINCS
      const newPqSigner = LeanSPHINCSSigner.generate();
      const rotateData = client.encodeRotateVerifier(leanAddr, newPqSigner.publicKey);
      const network = await ethers.provider.getNetwork();
      const built = await client.buildFrameTransaction({
        sender: accountAddr,
        chainId: network.chainId,
        nonce: await client.getNonce(accountAddr),
        calls: [{ target: accountAddr, value: 0n, data: rotateData }],
      });

      await sim.simulateFrameTx(
        accountAddr,
        built.txDigest,
        built.compressedSignature,
        2,
        built.execFrames
      );

      const account = await ethers.getContractAt("PQSmartAccount", accountAddr);
      expect(await account.verifier()).to.equal(leanAddr);
    });
  });
});
