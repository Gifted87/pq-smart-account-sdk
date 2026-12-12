import { ethers } from "ethers";
import { HybridSigner } from "./signers/hybrid";
import { LatticeSigner } from "./signers/lattice";
import { LeanSPHINCSSigner } from "./signers/leanSphincs";
import { FrameTransactionBuilder } from "./transactions/frameBuilder";
import { UserOpBuilder } from "./transactions/userOpBuilder";
import { PQScheme, PQSigner } from "./types";

const ACCOUNT_IFACE = new ethers.Interface([
  "function execute(address target, uint256 value, bytes data) returns (bytes)",
  "function executeBatch(address[] targets, uint256[] values, bytes[] datas) returns (bytes[])",
  "function rotateVerifier(address newVerifier, bytes newPublicKey)",
  "function nonce() view returns (uint256)",
]);

const FACTORY_IFACE = new ethers.Interface([
  "function createAccount(address verifier, bytes publicKey, bytes32 salt) returns (address)",
  "function computeAddress(address verifier, bytes publicKey, bytes32 salt) view returns (address)",
]);

export interface PQAccountConfig {
  signer: PQSigner;
  verifierAddress: string;
  factoryAddress: string;
  entryPointAddress: string;
  salt?: string;
  provider?: ethers.Provider;
}

/**
 * High-level Post-Quantum Smart Account Client.
 * Lets wallet teams create PQ signers, compute counterfactual addresses,
 * and build EIP-8141 Frame Transactions or ERC-4337 UserOperations.
 */
export class PQSmartAccountClient {
  readonly signer: PQSigner;
  readonly verifierAddress: string;
  readonly factoryAddress: string;
  readonly entryPointAddress: string;
  readonly salt: string;
  private readonly provider?: ethers.Provider;

  constructor(config: PQAccountConfig) {
    this.signer = config.signer;
    this.verifierAddress = config.verifierAddress;
    this.factoryAddress = config.factoryAddress;
    this.entryPointAddress = config.entryPointAddress;
    this.salt = config.salt ?? ethers.ZeroHash;
    this.provider = config.provider;
  }

  static createSigner(
    scheme: PQScheme,
    options?: { seed?: Uint8Array; ecdsaWallet?: ethers.Wallet | ethers.HDNodeWallet }
  ): PQSigner {
    if (scheme === "lean-sphincs") {
      return LeanSPHINCSSigner.generate(options?.seed);
    }
    if (scheme === "lattice") {
      return LatticeSigner.generate(options?.seed);
    }
    const wallet = options?.ecdsaWallet ?? ethers.Wallet.createRandom();
    const pq = LeanSPHINCSSigner.generate(options?.seed);
    return new HybridSigner(wallet, pq);
  }

  async getAddress(): Promise<string> {
    if (!this.provider) {
      throw new Error("Provider required to query counterfactual address");
    }
    const factory = new ethers.Contract(this.factoryAddress, FACTORY_IFACE, this.provider);
    return factory.computeAddress(this.verifierAddress, this.signer.publicKey, this.salt);
  }

  async getNonce(accountAddress: string): Promise<bigint> {
    if (!this.provider) {
      throw new Error("Provider required to query nonce");
    }
    const account = new ethers.Contract(accountAddress, ACCOUNT_IFACE, this.provider);
    return account.nonce();
  }

  encodeExecute(target: string, value: bigint, data: string = "0x"): string {
    return ACCOUNT_IFACE.encodeFunctionData("execute", [target, value, data]);
  }

  encodeRotateVerifier(newVerifier: string, newPublicKey: Uint8Array): string {
    return ACCOUNT_IFACE.encodeFunctionData("rotateVerifier", [newVerifier, newPublicKey]);
  }

  async buildFrameTransaction(params: {
    sender: string;
    chainId: bigint;
    nonce: bigint;
    calls: Array<{ target: string; value?: bigint; data?: string; gasLimit?: bigint }>;
  }) {
    const builder = new FrameTransactionBuilder({
      chainId: params.chainId,
      sender: params.sender,
      nonce: params.nonce,
    });

    for (const c of params.calls) {
      const execData = this.encodeExecute(c.target, c.value ?? 0n, c.data ?? "0x");
      builder.addExecutionFrame(params.sender, execData, c.gasLimit ?? 250_000n);
    }

    return builder.buildSigned(this.signer);
  }

  async buildUserOperation(params: {
    sender: string;
    chainId: bigint;
    nonce: bigint;
    target: string;
    value?: bigint;
    data?: string;
    initCode?: string;
  }) {
    const callData = this.encodeExecute(params.target, params.value ?? 0n, params.data ?? "0x");
    return UserOpBuilder.buildSigned({
      sender: params.sender,
      nonce: params.nonce,
      callData,
      signer: this.signer,
      entryPoint: this.entryPointAddress,
      chainId: params.chainId,
      initCode: params.initCode,
    });
  }
}
