export type PQScheme = "lean-sphincs" | "lattice" | "hybrid";

export interface PQKeyPair {
  scheme: PQScheme;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface PQSigner {
  readonly scheme: PQScheme;
  readonly publicKey: Uint8Array;
  sign(digest: Uint8Array): Promise<Uint8Array>;
}

export enum FrameMode {
  DEFAULT = 0,
  VERIFY = 1,
  SENDER = 2,
}

export interface Frame {
  mode: FrameMode;
  target: string;
  gasLimit: bigint;
  data: string;
}

export interface EIP8141FrameTransaction {
  type: "0x06";
  chainId: bigint;
  nonce: bigint;
  sender: string;
  frames: Frame[];
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
}

export interface PackedUserOperation {
  sender: string;
  nonce: bigint;
  initCode: string;
  callData: string;
  accountGasLimits: string;
  preVerificationGas: bigint;
  gasFees: string;
  paymasterAndData: string;
  signature: string;
}
