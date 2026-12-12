# Post-Quantum Smart Account SDK (`@pq-aa/sdk`)

A plug-and-play **Post-Quantum (PQ) Smart Contract Wallet SDK** built with **Solidity `0.8.28`**, **Hardhat**, and **TypeScript**, supporting **EIP-8141 Frame Transactions (`0x06`)**, **ERC-4337 Account Abstraction (`v0.7`)**, and **ERC-1271** dApp signature verification.

---

## Table of Contents

1. [Why Post-Quantum Smart Accounts?](#why-post-quantum-smart-accounts)
2. [Architecture Overview](#architecture-overview)
3. [Repository Structure](#repository-structure)
4. [Cryptographic Schemes & Verifiers](#cryptographic-schemes--verifiers)
   - [LeanSPHINCS (`LeanSPHINCSVerifier.sol`)](#1-leansphincs-leansphincsverifiersol)
   - [Lattice / ML-DSA-Compact (`LatticeVerifier.sol`)](#2-lattice--ml-dsa-compact-latticeverifiersol)
   - [Hybrid ECDSA + PQ (`HybridPQVerifier.sol`)](#3-hybrid-ecdsa--pq-hybridpqverifiersol)
5. [EIP-8141 Frame Transactions & ERC-4337 Compatibility](#eip-8141-frame-transactions--erc-4337-compatibility)
6. [Signature Compression & Calldata Optimization](#signature-compression--calldata-optimization)
7. [Benchmarks](#benchmarks)
8. [Installation & Quick Start](#installation--quick-start)
9. [SDK Usage Guide](#sdk-usage-guide)
   - [Creating a Signer & Smart Account Client](#creating-a-signer--smart-account-client)
   - [Sending an EIP-8141 Frame Transaction](#sending-an-eip-8141-frame-transaction)
   - [Sending an ERC-4337 `PackedUserOperation`](#sending-an-erc-4337-packeduseroperation)
   - [Hot-Swapping Verifiers (`rotateVerifier`)](#hot-swapping-verifiers-rotateverifier)
   - [ERC-1271 Off-Chain Signature Verification](#erc-1271-off-chain-signature-verification)
10. [Using GitHub Releases](#using-github-releases)
11. [Running Tests & Scripts](#running-tests--scripts)
11. [Security Notes](#security-notes)
12. [License](#license)

---

## Why Post-Quantum Smart Accounts?

Standard Ethereum Externally Owned Accounts (EOAs) rely on **ECDSA (`secp256k1`)**, which is vulnerable to Shor's algorithm on a sufficiently capable quantum computer. Ethereum's account abstraction roadmap—including **EIP-8141 (Frame Transactions, `0x06`)** and **ERC-4337**—decouples transaction authorization from hardcoded ECDSA, allowing smart accounts to verify arbitrary post-quantum signature schemes in EVM code.

However, implementing PQ verification in Solidity and integrating it with wallets and bundlers is non-trivial:
- Hash-based schemes (`leanSPHINCS` / SLH-DSA) and lattice-based schemes (ML-DSA) require careful domain separation, bitwise/polynomial math, and gas optimization.
- PQ signatures are significantly larger than 65-byte ECDSA signatures, increasing calldata gas and requiring bundler-aware gas estimation.
- Wallet teams need a safe migration path (such as 2-of-2 Hybrid ECDSA + PQ) and hot-swappable verifiers without redeploying user accounts.

`@pq-aa/sdk` packages the Solidity verifiers, modular smart account, on-chain calldata decompressor, TypeScript signers, and EIP-8141 / ERC-4337 transaction builders into a single drop-in toolkit.

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|                     TypeScript SDK (@pq-aa/sdk)                   |
|                                                                   |
|  PQSmartAccountClient                                             |
|   ├── Signers: LeanSPHINCSSigner | LatticeSigner | HybridSigner   |
|   ├── Codec:   compressSignature (Zero-RLE / Raw fallback)        |
|   └── Builders: FrameTransactionBuilder (EIP-8141 0x06)           |
|                 UserOpBuilder (ERC-4337 v0.7 PackedUserOperation) |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                     On-Chain Contracts (Solidity)                 |
|                                                                   |
|  PQSmartAccountFactory (CREATE2) ──► PQSmartAccount               |
|                                       ├── validateFrame (EIP-8141)|
|                                       ├── validateUserOp (4337)   |
|                                       ├── isValidSignature (1271) |
|                                       ├── CalldataDecompressor    |
|                                       └── IPQVerifier (swappable) |
|                                            ├── LeanSPHINCSVerifier|
|                                            ├── LatticeVerifier    |
|                                            └── HybridPQVerifier   |
+-------------------------------------------------------------------+
```

---

## Repository Structure

```text
pq-smart-account-sdk/
├── contracts/
│   ├── core/
│   │   ├── CalldataDecompressor.sol   # On-chain Zero-RLE / raw signature decompressor
│   │   ├── PQSmartAccount.sol         # Modular smart account (EIP-8141 + ERC-4337 + ERC-1271)
│   │   └── PQSmartAccountFactory.sol  # Deterministic CREATE2 account factory
│   ├── interfaces/
│   │   ├── IEIP8141Frame.sol          # FrameMode, Frame struct, APPROVE_MAGIC, validateFrame
│   │   ├── IERC4337Account.sol        # PackedUserOperation, IAccount, IERC1271
│   │   └── IPQVerifier.sol            # Standard verify / schemeName / expectedPublicKeySize
│   ├── mocks/
│   │   └── FrameEntryPointSim.sol     # Local EIP-8141 frame & ERC-4337 UserOp simulator
│   └── verifiers/
│       ├── HybridPQVerifier.sol       # 2-of-2 ECDSA + IPQVerifier migration verifier
│       ├── LatticeVerifier.sol        # Compact Z_q[X]/(X^N + 1) verifier + precompile hook
│       └── LeanSPHINCSVerifier.sol    # Keccak-256 FORS + WOTS+C + Merkle verifier
├── sdk/
│   ├── compression/
│   │   └── sigCodec.ts                # compressSignature / decompressSignature
│   ├── signers/
│   │   ├── hybrid.ts                  # HybridSigner (ECDSA + PQ)
│   │   ├── lattice.ts                 # LatticeSigner (Fiat-Shamir with Aborts)
│   │   └── leanSphincs.ts             # LeanSPHINCSSigner (Keccak-256)
│   ├── rpc/
│   │   ├── bundlerClient.ts           # Live ERC-4337 v0.7 & ERC-7677 Paymaster RPC client
│   │   └── hegotaClient.ts            # Live EIP-8141 Type 0x06 Hegota devnet RPC client
│   ├── transactions/
│   │   ├── frameBuilder.ts            # FrameTransactionBuilder (EIP-8141 0x06 + RLP)
│   │   └── userOpBuilder.ts           # UserOpBuilder (ERC-4337 v0.7 + gas estimation)
│   ├── client.ts                      # High-level PQSmartAccountClient
│   ├── index.ts                       # Public barrel exports
│   └── types.ts                       # Shared TypeScript interfaces and enums
├── test/
│   └── PQSmartAccount.test.ts         # Full Solidity + TypeScript integration test suite
├── scripts/
│   ├── benchmark.ts                   # Gas & signature size benchmark runner
│   └── deploy.ts                      # Live EVM / Sepolia / Hegota deployment script
├── examples/
│   └── quickstart.ts                  # End-to-end EIP-8141 quickstart script
├── .env.example
├── hardhat.config.ts
├── package.json
└── tsconfig.json
```

---

## Cryptographic Schemes & Verifiers

Every verifier implements [`IPQVerifier`](contracts/interfaces/IPQVerifier.sol):

```solidity
interface IPQVerifier {
    function verify(
        bytes32 digest,
        bytes calldata signature,
        bytes calldata publicKey
    ) external view returns (bool valid);

    function schemeName() external view returns (string memory);
    function expectedPublicKeySize() external view returns (uint256);
}
```

### 1. LeanSPHINCS (`LeanSPHINCSVerifier.sol`)
A stateless, hash-based signature verifier modeled on Ethereum's `leanSPHINCS` design, using EVM-native `keccak256` with explicit domain separation:
- **Hash Function:** `keccak256` (32-byte nodes, `N = 32`).
- **FORS (Forest of Random Subsets):** `FORS_K = 6` trees of height `FORS_A = 4` (16 leaves per tree).
- **Hypertree:** `HYPERTREE_D = 2` layers, each height `TREE_H = 4` (256 total WOTS+ leaf keypairs).
- **WOTS+C (Winternitz One-Time Signature with Checksum):** Base `W = 16` (64 digest nibbles + 3 checksum nibbles = `67` chains per layer).
- **Public Key:** `32 bytes` (`keccak256(pkSeed || topRoot)`).
- **Signature:** `5,568 bytes` (`R (32) || pkSeed (32) || FORS (960) || Layer0 (2,272) || Layer1 (2,272)`).

### 2. Lattice / ML-DSA (`LatticeVerifier.sol`)
A full `N = 256` NTT-accelerated Fiat-Shamir with Aborts (FIPS 204 / ML-DSA) verifier over $\mathbb{Z}_q[X]/(X^{256} + 1)$:
- **Parameters:** Ring dimension `N = 256`, Dilithium prime modulus `Q = 8380417` ($\zeta = 1753$, $N^{-1} \bmod Q = 8347681$), `GAMMA2 = (Q - 1) / 88 = 95232`, norm bound `MAX_Z_NORM = 130944` ($\gamma_1 - \beta = 131072 - 128$).
- **Verification:** Checks $\|z\|_\infty < \text{MAX\_Z\_NORM}$, runs forward NTT on $z, c, t$, computes $\hat{w} = \hat{A} \cdot \hat{z} - \hat{c} \cdot \hat{t} \pmod q$, runs inverse NTT, extracts `HighBits(w)`, and verifies $c_{\text{hash}} = \text{keccak256}(\text{seedA} \parallel \text{digest} \parallel w_1)$.
- **Precompile Hook:** Accepts an optional `precompile` address in its constructor (`address(0)` for pure Solidity NTT execution, or a native precompile address on PQ-enabled rollups / Hegotá devnets).
- **Public Key:** `1,056 bytes` (`seedA (32) || t (1,024)`).
- **Signature:** `1,056 bytes` (`cHash (32) || z (1,024)`).

### 3. Hybrid ECDSA + PQ (`HybridPQVerifier.sol`)
A 2-of-2 composite verifier requiring **both** a valid `secp256k1` ECDSA signature (with low-`s` malleability protection) and a valid signature from an underlying `IPQVerifier`:
- **Public Key:** `ecdsaSigner (20 bytes) || pqPublicKey`.
- **Signature:** `ecdsaSignature (65 bytes: r, s, v) || pqSignature`.
- Ideal for phased rollouts where teams want ECDSA battle-testing alongside quantum resistance before rotating to pure PQ.

---

## EIP-8141 Frame Transactions & ERC-4337 Compatibility

`PQSmartAccount` supports both future native Account Abstraction and today's bundler ecosystem:

1. **EIP-8141 Frame Transactions (`validateFrame`)**
   - Separates validation (`FrameMode.VERIFY`) from execution (`FrameMode.SENDER` / `FrameMode.DEFAULT`).
   - `FrameTransactionBuilder` computes the transaction digest over the `0x06` envelope and execution frames, signs it with the PQ signer, compresses the signature, and prepends a `VERIFY` frame calling `validateFrame(txDigest, signature, scope)`.
   - On success, `validateFrame` increments `nonce` and returns `APPROVE_MAGIC` (`bytes4(keccak256("APPROVE(uint8)"))`).
   - `FrameEntryPointSim.sol` (`simulateFrameTx`) lets you test full multi-frame flows locally on Hardhat.

2. **ERC-4337 (`validateUserOp`) & ERC-1271 (`isValidSignature`)**
   - Implements `IAccount.validateUserOp` for `PackedUserOperation` (ERC-4337 v0.7) and `IERC1271.isValidSignature` (`0x1626ba7e` on valid, `0xffffffff` on invalid).
   - `UserOpBuilder` automatically selects PQ-appropriate `verificationGasLimit` values (`1,200,000` for `lean-sphincs`, `6,500,000` for pure Solidity `lattice` NTT, `1,300,000` for `hybrid`) and computes `preVerificationGas` prior to hashing `userOpHash`.

---

## Signature Compression & Calldata Optimization

`sigCodec.ts` and `CalldataDecompressor.sol` implement a deterministic Zero-Run-Length Encoding (Zero-RLE) codec with automatic raw fallback:
- **`0x00 || rawBytes`**: Used when compression does not reduce byte length (worst-case overhead: `+1 byte`).
- **`0x01 || encodedBytes`**: Replaces consecutive `0x00` bytes (runs of `1..255`) with `0x00 <count>`, reducing calldata gas on sparse or zero-padded payloads.

---

## Benchmarks

Measured via `npm run benchmark` ([`scripts/benchmark.ts`](scripts/benchmark.ts)) on Hardhat EVM (`Solidity 0.8.28`, `viaIR: true`, optimizer `runs: 200`):

| Scheme | PubKey (B) | RawSig (B) | CompSig (B) | CalldataGas | VerifyGas |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `LeanSPHINCS (Keccak-256)` | 32 | 5,568 | 5,569 | 88,888 | 852,199 |
| `Lattice (ML-DSA N=256 NTT)` | 1,056 | 1,056 | 1,057 | 14,392 | 5,810,785 |
| `Hybrid (ECDSA + LeanSPHINCS)` | 52 | 5,633 | 5,634 | 89,928 | 874,033 |

---

## Installation & Quick Start

### Prerequisites
- **Node.js** `>= 18` (tested on `v26.14.0`)
- **npm** (tested on `11.21.3`)

### Setup

```bash
git clone https://github.com/Gifted87/pq-smart-account-sdk.git
cd pq-smart-account-sdk
npm install
npm run compile
npm test
```

Run the quickstart script to deploy a `LeanSPHINCS` smart account, sign a 2-frame EIP-8141 transaction, and execute an ETH transfer on Hardhat:

```bash
npm run quickstart
```

---

## SDK Usage Guide

### Creating a Signer & Smart Account Client

```typescript
import { ethers } from "ethers";
import { PQSmartAccountClient } from "@pq-aa/sdk";

// Choose "lean-sphincs", "lattice", or "hybrid"
const pqSigner = PQSmartAccountClient.createSigner("lean-sphincs");

const client = new PQSmartAccountClient({
  signer: pqSigner,
  verifierAddress: "<DEPLOYED_VERIFIER_ADDRESS>",
  factoryAddress: "<DEPLOYED_FACTORY_ADDRESS>",
  entryPointAddress: "<ENTRYPOINT_OR_SIM_ADDRESS>",
  provider: ethers.provider,
});

// Deterministic CREATE2 address
const accountAddress = await client.getAddress();
```

### Sending an EIP-8141 Frame Transaction

```typescript
const network = await ethers.provider.getNetwork();
const built = await client.buildFrameTransaction({
  sender: accountAddress,
  chainId: network.chainId,
  nonce: await client.getNonce(accountAddress),
  calls: [
    {
      target: recipientAddress,
      value: ethers.parseEther("0.25"),
      data: "0x",
    },
  ],
});

// built.tx is the EIP-8141 0x06 frame transaction (VERIFY frame + SENDER frames)
// built.compressedSignature is ready for calldata submission
await frameSim.simulateFrameTx(
  accountAddress,
  built.txDigest,
  built.compressedSignature,
  2, // scope: execution + payment
  built.execFrames
);
```

### Sending an ERC-4337 `PackedUserOperation`

```typescript
const { userOp, userOpHash } = await client.buildUserOperation({
  sender: accountAddress,
  chainId: network.chainId,
  nonce: await client.getNonce(accountAddress),
  target: recipientAddress,
  value: ethers.parseEther("0.1"),
});

await entryPointSim.handleUserOp(userOp, userOpHash);
```

### Hot-Swapping Verifiers (`rotateVerifier`)

Accounts can migrate between schemes (for example, from `HybridPQVerifier` to `LeanSPHINCSVerifier`) without redeploying or changing the account address:

```typescript
const newSigner = PQSmartAccountClient.createSigner("lean-sphincs");
const rotateCalldata = client.encodeRotateVerifier(
  leanVerifierAddress,
  newSigner.publicKey
);

const rotateTx = await client.buildFrameTransaction({
  sender: accountAddress,
  chainId: network.chainId,
  nonce: await client.getNonce(accountAddress),
  calls: [{ target: accountAddress, value: 0n, data: rotateCalldata }],
});
```

### ERC-1271 Off-Chain Signature Verification

```typescript
import { compressSignature } from "@pq-aa/sdk";

const digest = ethers.keccak256(ethers.toUtf8Bytes("Sign in with PQ Ethereum"));
const rawSig = await pqSigner.sign(ethers.getBytes(digest));
const compressedSig = compressSignature(rawSig);

const magic = await pqSmartAccount.isValidSignature(digest, compressedSig);
// magic === "0x1626ba7e"
```

---

## Using GitHub Releases

Prebuilt multi-platform release bundles (`linux-x64`, `darwin-arm64`, and `win32-x64`) and the installable npm tarball (`.tgz`) are published via GitHub Releases (automated by [`.github/workflows/release.yml`](.github/workflows/release.yml)).

### 1. Release Assets Included

| Asset | Contents |
| :--- | :--- |
| `pq-aa-sdk-v<version>-linux-x64.tar.gz` | Compiled SDK (`dist/`), Solidity contracts (`contracts/`), clean ABIs (`abis/`), `README.md` |
| `pq-aa-sdk-v<version>-darwin-arm64.tar.gz` | Same bundle built & verified on macOS (`arm64`) |
| `pq-aa-sdk-v<version>-win32-x64.zip` | Same bundle built & verified on Windows (`x64`) |
| `pq-aa-sdk-<version>.tgz` | Direct `npm install`-able package tarball for `@pq-aa/sdk` |
| `SHA256SUMS.txt` | SHA-256 checksums for every release archive |

### 2. Installing the SDK Directly from a GitHub Release

Install the `.tgz` tarball directly into any Node.js / TypeScript project without cloning the repo:

```bash
npm install https://github.com/Gifted87/pq-smart-account-sdk/releases/download/v0.1.0/pq-aa-sdk-0.1.0.tgz
```

Or download and verify a platform archive locally:

**Linux / macOS:**
```bash
curl -LO https://github.com/Gifted87/pq-smart-account-sdk/releases/download/v0.1.0/pq-aa-sdk-v0.1.0-linux-x64.tar.gz
curl -LO https://github.com/Gifted87/pq-smart-account-sdk/releases/download/v0.1.0/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf pq-aa-sdk-v0.1.0-linux-x64.tar.gz
```

**Windows (PowerShell):**
```powershell
Invoke-WebRequest -Uri "https://github.com/Gifted87/pq-smart-account-sdk/releases/download/v0.1.0/pq-aa-sdk-v0.1.0-win32-x64.zip" -OutFile "pq-aa-sdk-v0.1.0-win32-x64.zip"
Get-FileHash .\pq-aa-sdk-v0.1.0-win32-x64.zip -Algorithm SHA256
Expand-Archive .\pq-aa-sdk-v0.1.0-win32-x64.zip -DestinationPath .\pq-aa-sdk
```

### 3. Using the Contract ABIs & Bytecode from a Release

Each platform archive includes `abis/` containing clean JSON artifacts (`PQSmartAccount.json`, `PQSmartAccountFactory.json`, `LeanSPHINCSVerifier.json`, `LatticeVerifier.json`, `HybridPQVerifier.json`):

```typescript
import { ethers } from "ethers";
import LeanSPHINCSArtifact from "./pq-aa-sdk/abis/LeanSPHINCSVerifier.json";

const factory = new ethers.ContractFactory(
  LeanSPHINCSArtifact.abi,
  LeanSPHINCSArtifact.bytecode,
  signer
);
const verifier = await factory.deploy();
```

### 4. Publishing a New Multi-Platform Release

Tagging and pushing a version tag triggers `.github/workflows/release.yml`, which compiles, runs the full test suite on Ubuntu, macOS, and Windows, packages all platform archives + `SHA256SUMS.txt`, and publishes the GitHub Release:

```bash
git tag v0.1.0
git push origin v0.1.0
```

You can also generate the local release bundle at any time with:

```bash
npm run package:release
```

---

## Running Tests & Scripts

| Command | Description |
| :--- | :--- |
| `npm run compile` | Compiles all Solidity contracts and generates TypeChain typings |
| `npm test` | Runs the Hardhat Mocha test suite (`test/PQSmartAccount.test.ts`) |
| `npm run benchmark` | Prints public key sizes, signature sizes, calldata gas, and verify gas |
| `npm run deploy` | Deploys verifiers and `PQSmartAccountFactory` via `scripts/deploy.ts` |
| `npm run quickstart` | Runs `examples/quickstart.ts` on Hardhat |
| `npm run build` | Compiles the TypeScript SDK to `dist/` |

---

## Live RPC Clients (`HegotaFrameClient` & `BundlerClient`)

- **EIP-8141 Devnet Broadcast (`hegotaClient.ts`):** `built.rawTx` produces a complete `0x06 || RLP(...)` transaction payload ready for `HegotaFrameClient.sendRawFrameTransaction(built.rawTx)`.
- **ERC-4337 v0.7 Bundler & Paymaster (`bundlerClient.ts`):** `BundlerClient` supports `eth_sendUserOperation`, `eth_estimateUserOperationGas`, `eth_getUserOperationReceipt`, `eth_supportedEntryPoints`, and ERC-7677 `pm_getPaymasterData`.

---

## Security Notes

- **Research & SDK Preview:** These contracts and signers have **not** undergone a formal third-party security audit. Do not deploy with real mainnet funds without an independent audit.
- **Parameter Profiles:** `LeanSPHINCSVerifier` (`FORS_K=6, FORS_A=4, HYPERTREE_D=2, TREE_H=4`, `32`-byte pubkey, `5,568`-byte signature) and `LatticeVerifier` (`N=256` NTT + `HighBits`, `1,056`-byte pubkey/sig) implement full-structure EVM verifiers; production deployments should align with finalized Ethereum Foundation `leanSPHINCS` / NIST FIPS 204 parameters or native EIP-8141 precompiles.

---

## License

MIT
