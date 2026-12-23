import type { RpcBlock, RpcLog, RpcReceipt } from "./index.ts";

/**
 * event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
 * Circle FiatToken, commit fc85788bc7c23cefe3df1a757133048bfddadeaa,
 * contracts/v2/EIP3009.sol line 50.
 * topics[0] is Ethereum Keccak-256 (not SHA3-256) of
 * AuthorizationUsed(address,bytes32). The program that gave this value
 * gives TRANSFER_TOPIC0 of this package for Transfer(address,address,uint256).
 */
export const AUTHORIZATION_USED_TOPIC0 =
  "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";

const AUTH_TOPIC_OCTETS = AUTHORIZATION_USED_TOPIC0.slice(2);

export type AuthorizationPair = {
  authorizer: string;
  authorizationNonce: string;
};

type SnapshotLog = {
  address: string;
  topics: string[];
  data: string;
  transactionHash: string;
  blockHash: string;
  blockNumber: number;
  logIndex: number;
};

type SnapshotReceipt = {
  transactionHash: string;
  blockHash: string;
  blockNumber: number;
  byIndex: Map<number, SnapshotLog>;
  /** Every log names the transaction and the block that the receipt names. */
  consistent: boolean;
};

export function hexOctets(value: unknown, width: number | null): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const prefix = value.slice(0, 2);
  if (prefix !== "0x" && prefix !== "0X") {
    return null;
  }
  const body = value.slice(2);
  if (body.length % 2 !== 0) {
    return null;
  }
  if (width !== null && body.length !== width * 2) {
    return null;
  }
  if (!/^[0-9a-fA-F]*$/.test(body)) {
    return null;
  }
  return body.toLowerCase();
}

export function parseIndex(value: unknown): number | null {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      return null;
    }
    return value;
  }
  if (typeof value !== "string") {
    return null;
  }
  if (value[0] === "0" && (value[1] === "x" || value[1] === "X")) {
    if (!/^[0-9a-fA-F]+$/.test(value.slice(2))) {
      return null;
    }
    const n = BigInt(value);
    return n > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(n);
  }
  if (!/^[0-9]+$/.test(value)) {
    return null;
  }
  const n = Number(value);
  return Number.isSafeInteger(n) ? n : null;
}

export type ReceiptMap = Record<string, RpcReceipt | null> | Map<string, RpcReceipt | null>;

function readField(value: unknown, name: string): unknown {
  return (value as Record<string, unknown> | null | undefined)?.[name];
}

function lookupReceipt(receipts: ReceiptMap, hash: string): unknown {
  if (receipts instanceof Map) {
    return receipts.get(hash);
  }
  return Object.hasOwn(receipts, hash) ? receipts[hash] : undefined;
}

function transferHashKey(log: RpcLog): string {
  return String(log.transactionHash ?? "").toLowerCase();
}

function snapshotReceiptLog(log: unknown): SnapshotLog | null {
  const address = hexOctets(readField(log, "address"), 20);
  const data = hexOctets(readField(log, "data"), null);
  const transactionHash = hexOctets(readField(log, "transactionHash"), 32);
  const blockHash = hexOctets(readField(log, "blockHash"), 32);
  const blockNumber = parseIndex(readField(log, "blockNumber"));
  const logIndex = parseIndex(readField(log, "logIndex"));
  const topicsRaw = readField(log, "topics");
  if (
    address === null ||
    data === null ||
    transactionHash === null ||
    blockHash === null ||
    blockNumber === null ||
    logIndex === null ||
    !Array.isArray(topicsRaw)
  ) {
    return null;
  }
  const topics: string[] = [];
  for (const topic of topicsRaw) {
    const octets = hexOctets(topic, 32);
    if (octets === null) {
      return null;
    }
    topics.push(octets);
  }
  return { address, topics, data, transactionHash, blockHash, blockNumber, logIndex };
}

function snapshotReceipt(receipt: unknown): SnapshotReceipt | null {
  const logsRaw = readField(receipt, "logs");
  if (!Array.isArray(logsRaw)) {
    return null;
  }
  const transactionHash = hexOctets(readField(receipt, "transactionHash"), 32);
  const blockHash = hexOctets(readField(receipt, "blockHash"), 32);
  const blockNumber = parseIndex(readField(receipt, "blockNumber"));
  if (transactionHash === null || blockHash === null || blockNumber === null) {
    return null;
  }
  const byIndex = new Map<number, SnapshotLog>();
  let lowest = Number.MAX_SAFE_INTEGER;
  let highest = 0;
  let consistent = true;
  for (const raw of logsRaw) {
    const snap = snapshotReceiptLog(raw);
    if (snap === null || byIndex.has(snap.logIndex)) {
      return null;
    }
    byIndex.set(snap.logIndex, snap);
    lowest = Math.min(lowest, snap.logIndex);
    highest = Math.max(highest, snap.logIndex);
    if (
      snap.transactionHash !== transactionHash ||
      snap.blockHash !== blockHash ||
      snap.blockNumber !== blockNumber
    ) {
      consistent = false;
    }
  }
  // The indices are distinct, so they have no gap when the span equals the count.
  if (byIndex.size > 0 && highest - lowest + 1 !== byIndex.size) {
    return null;
  }
  return { transactionHash, blockHash, blockNumber, byIndex, consistent };
}

function topicsEqual(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((topic, n) => topic === hexOctets(b[n], 32));
}

function paddedAddress(topic: string): string | null {
  if (topic.slice(0, 24) !== "0".repeat(24)) {
    return null;
  }
  return topic.slice(24);
}

/** The receipt's copy of the Transfer, or null when the two disagree. */
function receiptAgreesWithTransfer(
  receipt: SnapshotReceipt,
  log: RpcLog,
  block: RpcBlock,
): SnapshotLog | null {
  const index = parseIndex(log.logIndex);
  const copy = index === null ? undefined : receipt.byIndex.get(index);
  if (
    copy === undefined ||
    !receipt.consistent ||
    receipt.transactionHash !== hexOctets(log.transactionHash, 32) ||
    receipt.blockHash !== hexOctets(log.blockHash, 32) ||
    receipt.blockHash !== hexOctets(block.hash, 32) ||
    receipt.blockNumber !== parseIndex(log.blockNumber) ||
    copy.address !== hexOctets(log.address, 20) ||
    copy.data !== hexOctets(log.data, null) ||
    !topicsEqual(copy.topics, log.topics)
  ) {
    return null;
  }
  return copy;
}

function pairFromReceipt(receipt: SnapshotReceipt, transfer: SnapshotLog): AuthorizationPair | null {
  if (transfer.topics.length !== 3 || transfer.data.length !== 64) {
    return null;
  }
  const from = paddedAddress(transfer.topics[1]!);
  const previous = receipt.byIndex.get(transfer.logIndex - 1);
  if (previous === undefined) {
    return null;
  }
  if (previous.topics.length !== 3) {
    return null;
  }
  if (previous.topics[0] !== AUTH_TOPIC_OCTETS) {
    return null;
  }
  if (previous.data.length !== 0) {
    return null;
  }
  const authorizer = paddedAddress(previous.topics[1]!);
  if (authorizer === null) {
    return null;
  }
  if (previous.address !== transfer.address) {
    return null;
  }
  if (authorizer !== from) {
    return null;
  }
  const nonce = previous.topics[2]!;
  return {
    authorizer: `0x${authorizer}`,
    authorizationNonce: `0x${nonce}`,
  };
}

/**
 * Reads the pair for one Transfer after another. Each receipt is checked once,
 * however many transfers its transaction holds.
 */
export function authorizationReader(
  receipts: ReceiptMap,
): (log: RpcLog, block: RpcBlock) => AuthorizationPair | null {
  const checked = new Map<string, SnapshotReceipt>();
  return (log, block) => {
    const hash = transferHashKey(log);
    let snapshot = checked.get(hash) ?? null;
    if (snapshot === null) {
      const receipt = lookupReceipt(receipts, hash);
      if (receipt === undefined || receipt === null) {
        throw new Error(`missing-receipt ${hash}`);
      }
      snapshot = snapshotReceipt(receipt);
      if (snapshot === null) {
        throw new Error(`receipt-shape ${hash}`);
      }
      checked.set(hash, snapshot);
    }
    const copy = receiptAgreesWithTransfer(snapshot, log, block);
    if (copy === null) {
      throw new Error(`receipt-log-mismatch ${hash}`);
    }
    return pairFromReceipt(snapshot, copy);
  };
}

/** Equal by value; two values that cannot be read are equal when their text is. */
function sameValue(a: unknown, b: unknown, read: (value: unknown) => string | number | null): boolean {
  const left = read(a);
  const right = read(b);
  if (left === null && right === null) {
    return String(a).toLowerCase() === String(b).toLowerCase();
  }
  return left === right;
}

function sameLog(a: RpcLog, b: RpcLog): boolean {
  const octets = (value: unknown) => hexOctets(value, null);
  return (
    sameValue(a.address, b.address, octets) &&
    sameValue(a.data, b.data, octets) &&
    sameValue(a.blockNumber, b.blockNumber, parseIndex) &&
    sameValue(a.blockHash, b.blockHash, octets) &&
    a.topics.length === b.topics.length &&
    a.topics.every((topic, n) => sameValue(topic, b.topics[n], octets))
  );
}

function joinKey(log: RpcLog): string {
  return `${transferHashKey(log)}:${parseIndex(log.logIndex) ?? log.logIndex}`;
}

export function joinRangeLogs(outLogs: RpcLog[], inLogs: RpcLog[]): RpcLog[] {
  const seen = new Map<string, RpcLog>();
  const out: RpcLog[] = [];
  for (const log of [...outLogs, ...inLogs]) {
    const key = joinKey(log);
    const previous = seen.get(key);
    if (previous === undefined) {
      seen.set(key, log);
      out.push(log);
      continue;
    }
    if (!sameLog(previous, log)) {
      throw new Error(`conflicting-log ${key}`);
    }
  }
  return out;
}

/** `0x` and 40 lowercase hex digits, or null. Only a missing `0x` is added, nothing is cut or padded. */
export function exactAddress(value: string): string | null {
  const octets = hexOctets(/^0x/i.test(value) ? value : `0x${value}`, 20);
  return octets === null ? null : `0x${octets}`;
}

/** `contract` is an address of the map in the form `exactAddress` gives, or null. */
export function isSupportedUsdcLog(log: RpcLog, contract: string | null): boolean {
  return `0x${hexOctets(log.address, 20)}` === contract;
}

/** One time and one hash per block number, however the number is written in the keys. */
export function blockReader(
  blocks: Record<string, RpcBlock>,
): (n: number | string) => RpcBlock | undefined {
  const byNumber = new Map<number, RpcBlock>();
  for (const [key, block] of Object.entries(blocks)) {
    const n = parseIndex(key);
    if (n === null) {
      continue;
    }
    const first = byNumber.get(n) ?? block;
    if (
      !sameValue(first.hash, block.hash, (value) => hexOctets(value, null)) ||
      !sameValue(first.timestamp, block.timestamp, parseIndex)
    ) {
      throw new Error(`conflicting-block ${n}`);
    }
    byNumber.set(n, first);
  }
  return (n) => byNumber.get(parseIndex(n) ?? -1);
}
