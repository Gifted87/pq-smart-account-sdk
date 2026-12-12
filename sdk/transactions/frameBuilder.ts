import { ethers } from "ethers";
import { compressSignature } from "../compression/sigCodec";
import { EIP8141FrameTransaction, Frame, FrameMode, PQSigner } from "../types";

function toMinimalHex(val: bigint): string {
  if (val === 0n) return "0x";
  let hex = val.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  return "0x" + hex;
}

export class FrameTransactionBuilder {
  private chainId: bigint;
  private sender: string;
  private nonce: bigint;
  private frames: Frame[] = [];
  private maxPriorityFeePerGas: bigint;
  private maxFeePerGas: bigint;

  constructor(params: {
    chainId: bigint;
    sender: string;
    nonce: bigint;
    maxPriorityFeePerGas?: bigint;
    maxFeePerGas?: bigint;
  }) {
    this.chainId = params.chainId;
    this.sender = params.sender;
    this.nonce = params.nonce;
    this.maxPriorityFeePerGas = params.maxPriorityFeePerGas ?? 1_000_000_000n;
    this.maxFeePerGas = params.maxFeePerGas ?? 20_000_000_000n;
  }

  addExecutionFrame(target: string, data: string, gasLimit: bigint = 200_000n): this {
    this.frames.push({
      mode: FrameMode.SENDER,
      target,
      gasLimit,
      data,
    });
    return this;
  }

  addPaymasterFrame(paymaster: string, data: string, gasLimit: bigint = 100_000n): this {
    this.frames.push({
      mode: FrameMode.DEFAULT,
      target: paymaster,
      gasLimit,
      data,
    });
    return this;
  }

  /**
   * Computes the canonical EIP-8141 signing digest over the RLP-encoded
   * transaction envelope and execution frames (excluding VERIFY frame calldata).
   */
  computeTxDigest(): string {
    const rlpFrames = this.frames.map((f) => [
      toMinimalHex(BigInt(f.mode)),
      f.target,
      toMinimalHex(f.gasLimit),
      f.data,
    ]);

    const unsignedPayload = ethers.encodeRlp([
      toMinimalHex(this.chainId),
      toMinimalHex(this.nonce),
      toMinimalHex(this.maxPriorityFeePerGas),
      toMinimalHex(this.maxFeePerGas),
      this.sender,
      rlpFrames,
    ]);

    return ethers.keccak256(ethers.concat(["0x06", unsignedPayload]));
  }

  /**
   * Serializes a complete signed EIP-8141 Type 0x06 raw transaction for `eth_sendRawTransaction`.
   */
  static serializeRawTransaction(tx: EIP8141FrameTransaction): string {
    const rlpFrames = tx.frames.map((f) => [
      toMinimalHex(BigInt(f.mode)),
      f.target,
      toMinimalHex(f.gasLimit),
      f.data,
    ]);

    const payload = ethers.encodeRlp([
      toMinimalHex(tx.chainId),
      toMinimalHex(tx.nonce),
      toMinimalHex(tx.maxPriorityFeePerGas),
      toMinimalHex(tx.maxFeePerGas),
      tx.sender,
      rlpFrames,
    ]);

    return ethers.concat(["0x06", payload]);
  }

  /**
   * Builds, signs, and RLP-serializes the EIP-8141 Frame Transaction,
   * prepending the VERIFY frame with a calldata-compressed PQ signature.
   */
  async buildSigned(
    signer: PQSigner,
    scope: number = 2, // 2 = execution + payment
    verifyGasLimit?: bigint
  ): Promise<{
    tx: EIP8141FrameTransaction;
    rawTx: string;
    txDigest: string;
    compressedSignature: Uint8Array;
    rawSignature: Uint8Array;
    execFrames: Frame[];
  }> {
    const defaultVerifyGasByScheme: Record<PQSigner["scheme"], bigint> = {
      "lean-sphincs": 1_200_000n,
      lattice: 6_500_000n, // Pure Solidity N=256 NTT (~5.81M gas); override when precompile is active
      hybrid: 1_300_000n,
    };
    const resolvedVerifyGasLimit = verifyGasLimit ?? defaultVerifyGasByScheme[signer.scheme];

    const txDigest = this.computeTxDigest();
    const rawSignature = await signer.sign(ethers.getBytes(txDigest));
    const compressedSignature = compressSignature(rawSignature);

    const iface = new ethers.Interface([
      "function validateFrame(bytes32 txDigest, bytes signature, uint8 scope) returns (bytes4)",
    ]);
    const verifyCalldata = iface.encodeFunctionData("validateFrame", [
      txDigest,
      compressedSignature,
      scope,
    ]);

    const verifyFrame: Frame = {
      mode: FrameMode.VERIFY,
      target: this.sender,
      gasLimit: resolvedVerifyGasLimit,
      data: verifyCalldata,
    };

    const execFrames = [...this.frames];
    const tx: EIP8141FrameTransaction = {
      type: "0x06",
      chainId: this.chainId,
      nonce: this.nonce,
      sender: this.sender,
      frames: [verifyFrame, ...execFrames],
      maxPriorityFeePerGas: this.maxPriorityFeePerGas,
      maxFeePerGas: this.maxFeePerGas,
    };

    const rawTx = FrameTransactionBuilder.serializeRawTransaction(tx);

    return {
      tx,
      rawTx,
      txDigest,
      compressedSignature,
      rawSignature,
      execFrames,
    };
  }
}
