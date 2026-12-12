import { ethers } from "ethers";

interface RpcResponse<T> {
  jsonrpc: "2.0";
  id: number;
  result?: T;
  error?: { code: number; message: string };
}

/**
 * JSON-RPC client for broadcasting EIP-8141 Type 0x06 Frame Transactions
 * to Hegotá / PQ devnets (e.g., hegota-devnet-0, pq-devnet-1).
 */
export class HegotaFrameClient {
  private readonly rpcUrl: string;
  private nextId = 1;

  constructor(rpcUrl: string) {
    this.rpcUrl = rpcUrl;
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
      throw new Error(`Hegota RPC HTTP error ${res.status}: ${await res.text()}`);
    }
    const json = (await res.json()) as RpcResponse<T>;
    if (json.error) {
      throw new Error(`Hegota RPC error ${json.error.code}: ${json.error.message}`);
    }
    return json.result as T;
  }

  async getChainId(): Promise<bigint> {
    const hex = await this.call<string>("eth_chainId", []);
    return BigInt(hex);
  }

  async getTransactionCount(address: string): Promise<bigint> {
    const hex = await this.call<string>("eth_getTransactionCount", [address, "pending"]);
    return BigInt(hex);
  }

  async sendRawFrameTransaction(rawTx: string): Promise<string> {
    if (!rawTx.startsWith("0x06")) {
      throw new Error("Expected EIP-8141 Type 0x06 serialized transaction");
    }
    return this.call<string>("eth_sendRawTransaction", [rawTx]);
  }

  async waitForReceipt(
    txHash: string,
    timeoutMs: number = 60_000,
    pollIntervalMs: number = 2_000
  ): Promise<ethers.TransactionReceipt> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const receipt = await this.call<ethers.TransactionReceipt | null>(
        "eth_getTransactionReceipt",
        [txHash]
      );
      if (receipt) return receipt;
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
    throw new Error(`Timed out waiting for EIP-8141 receipt: ${txHash}`);
  }
}
