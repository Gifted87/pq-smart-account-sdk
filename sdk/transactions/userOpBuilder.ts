import { ethers } from "ethers";
import { compressSignature } from "../compression/sigCodec";
import { PackedUserOperation, PQSigner } from "../types";

export function estimateCalldataGas(data: Uint8Array): bigint {
  let gas = 0n;
  for (const byte of data) {
    gas += byte === 0 ? 4n : 16n;
  }
  return gas;
}

export function packGasLimits(verificationGasLimit: bigint, callGasLimit: bigint): string {
  const high = ethers.zeroPadValue(ethers.toBeArray(verificationGasLimit), 16);
  const low = ethers.zeroPadValue(ethers.toBeArray(callGasLimit), 16);
  return ethers.concat([high, low]);
}

export class UserOpBuilder {
  /**
   * Builds and signs an ERC-4337 v0.7 PackedUserOperation with PQ signature compression
   * and PQ-aware gas estimation.
   */
  static async buildSigned(params: {
    sender: string;
    nonce: bigint;
    callData: string;
    signer: PQSigner;
    entryPoint: string;
    chainId: bigint;
    initCode?: string;
    paymasterAndData?: string;
    callGasLimit?: bigint;
  }): Promise<{
    userOp: PackedUserOperation;
    userOpHash: string;
    rawSignatureBytes: number;
    compressedSignatureBytes: number;
    calldataGas: bigint;
  }> {
    const verificationGasByScheme: Record<PQSigner["scheme"], bigint> = {
      "lean-sphincs": 1_200_000n,
      lattice: 1_200_000n,
      hybrid: 1_300_000n,
    };

    const verificationGasLimit = verificationGasByScheme[params.signer.scheme];
    const callGasLimit = params.callGasLimit ?? 250_000n;
    const initCode = params.initCode ?? "0x";
    const paymasterAndData = params.paymasterAndData ?? "0x";

    const partial: PackedUserOperation = {
      sender: params.sender,
      nonce: params.nonce,
      initCode,
      callData: params.callData,
      accountGasLimits: packGasLimits(verificationGasLimit, callGasLimit),
      preVerificationGas: 60_000n,
      gasFees: packGasLimits(1_000_000_000n, 20_000_000_000n),
      paymasterAndData,
      signature: "0x",
    };

    const userOpHash = UserOpBuilder.computeUserOpHash(
      partial,
      params.entryPoint,
      params.chainId
    );

    const rawSig = await params.signer.sign(ethers.getBytes(userOpHash));
    const compressedSig = compressSignature(rawSig);
    const calldataGas = estimateCalldataGas(compressedSig);

    const userOp: PackedUserOperation = {
      ...partial,
      preVerificationGas: 21_000n + calldataGas,
      signature: ethers.hexlify(compressedSig),
    };

    return {
      userOp,
      userOpHash,
      rawSignatureBytes: rawSig.length,
      compressedSignatureBytes: compressedSig.length,
      calldataGas,
    };
  }

  static computeUserOpHash(
    userOp: PackedUserOperation,
    entryPoint: string,
    chainId: bigint
  ): string {
    const abiCoder = ethers.AbiCoder.defaultAbiCoder();
    const packed = abiCoder.encode(
      [
        "address",
        "uint256",
        "bytes32",
        "bytes32",
        "bytes32",
        "uint256",
        "bytes32",
        "bytes32",
      ],
      [
        userOp.sender,
        userOp.nonce,
        ethers.keccak256(userOp.initCode),
        ethers.keccak256(userOp.callData),
        userOp.accountGasLimits,
        userOp.preVerificationGas,
        userOp.gasFees,
        ethers.keccak256(userOp.paymasterAndData),
      ]
    );

    return ethers.keccak256(
      abiCoder.encode(["bytes32", "address", "uint256"], [ethers.keccak256(packed), entryPoint, chainId])
    );
  }
}
