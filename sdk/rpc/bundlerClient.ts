import { ethers } from "ethers";
import { PackedUserOperation } from "../types";

export const ENTRYPOINT_V07_ADDRESS = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";

interface RpcResponse<T> {
  jsonrpc: "2.0";
  id: number;
  result?: T;
  error?: { code: number; message: string; data?: unknown };
}

function serializePackedUserOp(op: PackedUserOperation) {
  return {
    sender: op.sender,
    nonce: ethers.toQuantity(op.nonce),
    initCode: op.initCode,
    callData: op.callData,
    accountGasLimits: op.accountGasLimits,
    preVerificationGas: ethers.toQuantity(op.preVerificationGas),
    gasFees: op.gasFees,
    paymasterAndData: op.paymasterAndData,
    signature: op.signature,
  };
}

/**
 * Live ERC-4337 v0.7 Bundler & ERC-7677 Paymaster JSON-RPC client.
 */
export class BundlerClient {
  private readonly rpcUrl: string;
  private readonly entryPoint: string;
  private nextId = 1;

  constructor(rpcUrl: string, entryPoint: string = ENTRYPOINT_V07_ADDRESS) {
    this.rpcUrl = rpcUrl;
    this.entryPoint = entryPoint;
  }

  private async call<T>(method: string, params: unknown[]): Promise<T> {
    const res = await fetch(this.rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: this.nextId++,
        method,
        params,
      }),
    });
    if (!res.ok) {
      throw new Error(`Bundler HTTP error ${res.status}: ${await res.text()}`);
    }
    const json = (await res.json()) as RpcResponse<T>;
    if (json.error) {
      throw new Error(`Bundler RPC error ${json.error.code}: ${json.error.message}`);
    }
    return json.result as T;
  }

  async supportedEntryPoints(): Promise<string[]> {
    return this.call<string[]>("eth_supportedEntryPoints", []);
  }

  async estimateUserOperationGas(userOp: PackedUserOperation): Promise<{
    preVerificationGas: string;
    verificationGasLimit: string;
    callGasLimit: string;
  }> {
    return this.call("eth_estimateUserOperationGas", [
      serializePackedUserOp(userOp),
      this.entryPoint,
    ]);
  }

  async sendUserOperation(userOp: PackedUserOperation): Promise<string> {
    return this.call<string>("eth_sendUserOperation", [
      serializePackedUserOp(userOp),
      this.entryPoint,
    ]);
  }

  async getUserOperationReceipt(userOpHash: string): Promise<unknown | null> {
    return this.call("eth_getUserOperationReceipt", [userOpHash]);
  }

  async waitForUserOperationReceipt(
    userOpHash: string,
    timeoutMs: number = 60_000,
    pollIntervalMs: number = 2_000
  ): Promise<unknown> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const receipt = await this.getUserOperationReceipt(userOpHash);
      if (receipt) return receipt;
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
    throw new Error(`Timed out waiting for UserOp receipt: ${userOpHash}`);
  }

  /**
   * ERC-7677 Paymaster sponsorship helper (`pm_getPaymasterData`).
   */
  async getPaymasterData(
    userOp: PackedUserOperation,
    chainId: bigint,
    context: Record<string, unknown> = {}
  ): Promise<{ paymasterAndData: string }> {
    return this.call("pm_getPaymasterData", [
      serializePackedUserOp(userOp),
      this.entryPoint,
      ethers.toQuantity(chainId),
      context,
    ]);
  }
}
