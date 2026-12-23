import type { RailExtractBody, RailSettlement } from "@cedulon/x402-adapter";
import {
  AUTHORIZATION_USED_TOPIC0,
  authorizationReader,
  blockReader,
  exactAddress,
  isSupportedUsdcLog,
  joinRangeLogs,
  type ReceiptMap,
} from "./usdc-receipt.ts";

export { AUTHORIZATION_USED_TOPIC0 };

/** Circle USDC on Base Sepolia. Public contract address, not a credential. */
export const BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
/** Circle USDC on Base. Public contract address, not a credential. */
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const TRANSFER_TOPIC0 =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
export const USDC_DECIMALS = 6;
/** Backward-compatible Sepolia rail name. New extracts take the id from the USDC map. */
export const RAIL_ID = "base-sepolia-usdc";
/** Base. Public chain id, not a credential. */
export const BASE_CHAIN_ID = 8453;

const USDC_RAILS: Record<string, { railId: string; chainId: number }> = {
  [BASE_SEPOLIA_USDC.toLowerCase()]: { railId: RAIL_ID, chainId: 84532 },
  [BASE_USDC.toLowerCase()]: { railId: "base-usdc", chainId: BASE_CHAIN_ID },
};

function resolveRailId(usdc: string, explicit?: string): string {
  const known = USDC_RAILS[normalizeAddress(usdc)];
  if (known) {
    return known.railId;
  }
  if (explicit) {
    return explicit;
  }
  throw new Error("unknown-usdc-contract");
}

export type RpcLog = {
  address: string;
  topics: string[];
  data: string;
  transactionHash: string;
  blockNumber: string;
  logIndex: string;
  blockHash?: string;
};

export type RpcBlock = {
  timestamp: string;
  hash?: string;
};

export type RpcReceipt = {
  transactionHash: string;
  blockHash: string;
  blockNumber: string;
  logs: RpcLog[];
};

export type DecodeTransfer = {
  from: string;
  to: string;
  amount: string;
  txHash: string;
  blockNumber: string;
  logIndex: string;
};

export function normalizeAddress(addr: string): string {
  const hex = addr.replace(/^0x/i, "").toLowerCase();
  if (hex.length === 64) {
    return `0x${hex.slice(24)}`;
  }
  return `0x${hex.padStart(40, "0")}`;
}

export function padTopicAddress(addr: string): string {
  return `0x${normalizeAddress(addr).slice(2).padStart(64, "0")}`;
}

export function hexToBigInt(hex: string): bigint {
  return BigInt(hex);
}

export function decodeTransferLog(log: RpcLog): DecodeTransfer | null {
  if (!log.topics[0] || log.topics[0].toLowerCase() !== TRANSFER_TOPIC0) {
    return null;
  }
  if (log.topics.length < 3) {
    return null;
  }
  return {
    from: normalizeAddress(log.topics[1]),
    to: normalizeAddress(log.topics[2]),
    amount: hexToBigInt(log.data || "0x0").toString(),
    txHash: log.transactionHash.toLowerCase(),
    blockNumber: log.blockNumber,
    logIndex: log.logIndex,
  };
}

export function involvesAccount(decoded: DecodeTransfer, account: string): boolean {
  const who = normalizeAddress(account);
  return decoded.from === who || decoded.to === who;
}

/**
 * ref is `${txHash}:${logIndex}`. A bare tx hash collides when one
 * transaction emits two Transfer events; the suffix keeps RailSettlement
 * refs unique so the existing audit engine can consume the extract.
 */
export function settlementRef(txHash: string, logIndex: string): string {
  return `${txHash.toLowerCase()}:${Number(logIndex)}`;
}

export function logsToExtract(input: {
  logs: RpcLog[];
  blocks: Record<string, RpcBlock>;
  account: string;
  fromBlock: number | string;
  toBlock: number | string;
  currency?: string;
  decimals?: number;
  usdc?: string;
  railId?: string;
  receipts?: ReceiptMap;
}): RailExtractBody {
  assertBlockRange(input.fromBlock, input.toBlock);
  const receipts = input.receipts;
  const readBlock = receipts === undefined ? null : blockReader(input.blocks);
  const boundary = readBlock ?? ((n: number | string) => lookupBlock(input.blocks, n));
  const fromBoundary = boundary(input.fromBlock);
  if (!fromBoundary) {
    throw new Error(`missing-boundary-block ${input.fromBlock}`);
  }
  const toBoundary = boundary(input.toBlock);
  if (!toBoundary) {
    throw new Error(`missing-boundary-block ${input.toBlock}`);
  }
  const currency = input.currency ?? "USDC";
  const settlements: RailSettlement[] = [];
  const readAuthorization = receipts === undefined ? null : authorizationReader(receipts);
  const contract = receipts === undefined ? null : knownContract(input.usdc ?? BASE_SEPOLIA_USDC);
  for (const log of input.logs) {
    const decoded = decodeTransferLog(log);
    if (!decoded || !involvesAccount(decoded, input.account)) {
      continue;
    }
    const block =
      readBlock === null
        ? (input.blocks[log.blockNumber] ?? input.blocks[log.blockNumber.toLowerCase()])
        : readBlock(log.blockNumber);
    if (!block) {
      throw new Error(`missing-block ${log.blockNumber}`);
    }
    const timestampMs = Number(hexToBigInt(block.timestamp)) * 1000;
    const row: RailSettlement = {
      ref: settlementRef(decoded.txHash, decoded.logIndex),
      amount: decoded.amount,
      currency,
      timestampMs,
    };
    if (readAuthorization !== null && isSupportedUsdcLog(log, contract)) {
      const pair = readAuthorization(log, block);
      if (pair !== null) {
        row.authorizer = pair.authorizer;
        row.authorizationNonce = pair.authorizationNonce;
      }
    }
    settlements.push(row);
  }
  return {
    accountId: normalizeAddress(input.account),
    railId: resolveRailId(input.usdc ?? BASE_SEPOLIA_USDC, input.railId),
    windowStartMs: Number(hexToBigInt(fromBoundary.timestamp)) * 1000,
    windowEndMs: Number(hexToBigInt(toBoundary.timestamp)) * 1000 + 1,
    settlements,
  };
}

export type RpcPost = (method: string, params: unknown[]) => Promise<unknown>;

export function makeRpc(rpcUrl: string, fetchImpl: typeof fetch = fetch): RpcPost {
  return async (method, params) => {
    const res = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!res.ok) {
      throw new Error(`rpc-http ${res.status}`);
    }
    const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (body.error) {
      throw new Error(`rpc-error ${body.error.message ?? "unknown"}`);
    }
    return body.result;
  };
}

export async function fetchUsdcExtract(input: {
  rpc: RpcPost;
  account: string;
  fromBlock: number | string;
  toBlock: number | string;
  usdc?: string;
  railId?: string;
}): Promise<RailExtractBody> {
  assertBlockRange(input.fromBlock, input.toBlock);
  const usdc = input.usdc ?? BASE_SEPOLIA_USDC;
  const contract = knownContract(usdc);
  const known = contract === null ? undefined : USDC_RAILS[contract];
  if (!known && !input.railId) {
    throw new Error("unknown-usdc-contract");
  }
  if (known) {
    const chainId = parseChainId(await input.rpc("eth_chainId", []));
    if (chainId !== known.chainId) {
      throw new Error("usdc-chain-mismatch");
    }
  }
  const accountTopic = padTopicAddress(input.account);
  const range = {
    fromBlock: toHexBlock(input.fromBlock),
    toBlock: toHexBlock(input.toBlock),
    address: usdc,
  };
  const [outLogs, inLogs] = await Promise.all([
    input.rpc("eth_getLogs", [{ ...range, topics: [TRANSFER_TOPIC0, accountTopic] }]),
    input.rpc("eth_getLogs", [{ ...range, topics: [TRANSFER_TOPIC0, null, accountTopic] }]),
  ]);
  const rangeLogs = [...asLogs(outLogs), ...asLogs(inLogs)];
  const logs = known ? joinRangeLogs(asLogs(outLogs), asLogs(inLogs)) : dedupeLogs(rangeLogs);
  const fromHex = toHexBlock(input.fromBlock);
  const toHex = toHexBlock(input.toBlock);
  const blockNums = new Set<string>([fromHex, toHex, ...logs.map((l) => l.blockNumber)]);
  const blocks: Record<string, RpcBlock> = {};
  const asked = new Set<string>();
  for (const num of blockNums) {
    const hex = toHexBlock(num);
    if (known && asked.has(hex)) {
      continue;
    }
    asked.add(hex);
    const block = (await input.rpc("eth_getBlockByNumber", [hex, false])) as RpcBlock | null;
    if (!block) {
      throw new Error(`missing-block ${hex}`);
    }
    const stamp: RpcBlock = known
      ? { timestamp: block.timestamp, hash: block.hash }
      : { timestamp: block.timestamp };
    blocks[num] = stamp;
    blocks[hex] = stamp;
    blocks[hex.toLowerCase()] = stamp;
  }
  if (!known) {
    return logsToExtract({
      logs,
      blocks,
      account: input.account,
      fromBlock: input.fromBlock,
      toBlock: input.toBlock,
      usdc,
      railId: input.railId,
    });
  }
  const receipts: Record<string, RpcReceipt | null> = {};
  const seenTx = new Set<string>();
  for (const log of logs) {
    const decoded = decodeTransferLog(log);
    if (!decoded || !involvesAccount(decoded, input.account)) {
      continue;
    }
    if (!isSupportedUsdcLog(log, contract)) {
      continue;
    }
    const hash = decoded.txHash;
    if (seenTx.has(hash)) {
      continue;
    }
    seenTx.add(hash);
    receipts[hash] = (await input.rpc("eth_getTransactionReceipt", [hash])) as RpcReceipt | null;
  }
  return logsToExtract({
    logs,
    blocks,
    account: input.account,
    fromBlock: input.fromBlock,
    toBlock: input.toBlock,
    usdc,
    railId: input.railId,
    receipts,
  });
}

function toHexBlock(n: number | string): string {
  return `0x${BigInt(n).toString(16)}`;
}

/**
 * The contract as the address map writes it, or null when the map does not hold
 * it. An address that only cutting or padding turns into one of the map is refused.
 */
function knownContract(usdc: string): string | null {
  const address = exactAddress(usdc);
  if (address === null && USDC_RAILS[normalizeAddress(usdc)]) {
    throw new Error("unknown-usdc-contract");
  }
  return address !== null && USDC_RAILS[address] ? address : null;
}

function lookupBlock(blocks: Record<string, RpcBlock>, n: number | string): RpcBlock | undefined {
  const hex = toHexBlock(n);
  const dec = typeof n === "string" && /^0x/i.test(n) ? BigInt(n).toString(10) : String(n);
  return blocks[hex] ?? blocks[hex.toLowerCase()] ?? blocks[String(n)] ?? blocks[dec];
}

/** A window whose end is before its start would report a negative span. */
function assertBlockRange(from: number | string, to: number | string): void {
  if (BigInt(from) > BigInt(to)) {
    throw new Error(`inverted-block-range ${from} > ${to}`);
  }
}

function parseChainId(value: unknown): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  try {
    return Number(BigInt(String(value)));
  } catch {
    throw new Error("rpc-chain-id-shape");
  }
}

function asLogs(value: unknown): RpcLog[] {
  if (!Array.isArray(value)) {
    throw new Error("eth_getLogs-shape");
  }
  return value as RpcLog[];
}

export {
  BASE_SEPOLIA_CHAIN_ID,
  ERC20_TRANSFER_SELECTOR,
  argvRequestsKey,
  broadcastAllowed,
  encodeTransferCalldata,
  executeWrite,
  formatWriteResult,
  loadWriteKey,
  planTransfer,
  type BroadcastFn,
  type IntendedTransfer,
  type WriteResult,
} from "./write-plan.ts";

function dedupeLogs(logs: RpcLog[]): RpcLog[] {
  const seen = new Set<string>();
  const out: RpcLog[] = [];
  for (const log of logs) {
    const key = `${log.transactionHash}:${log.logIndex}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(log);
  }
  return out;
}
