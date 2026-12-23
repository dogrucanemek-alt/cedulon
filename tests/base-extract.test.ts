import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { AMOUNT_RE } from "@cedulon/receipts";
import { audit } from "@cedulon/audit";
import { canonical } from "@cedulon/core";
import {
  generateExtractKeys,
  signRailExtract,
  verifyRailExtract,
} from "@cedulon/x402-adapter";
import {
  BASE_SEPOLIA_USDC,
  RAIL_ID,
  TRANSFER_TOPIC0,
  USDC_DECIMALS,
  fetchUsdcExtract,
  logsToExtract,
  type RpcLog,
  type RpcPost,
} from "@cedulon/base-extract";

/** Circle USDC on Base. Public contract address, not a credential. */
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

/*
 * Fixtures are synthesized from the ERC-20 Transfer ABI
 * (topic0 = keccak256("Transfer(address,address,uint256)"), indexed from/to,
 * uint256 data). Layout matches Base Sepolia USDC
 * (Circle 0x036CbD53842c5426634e7929541eC2318f3dCF7e). Not captured from a node.
 */
const ACCOUNT = "0x1111111111111111111111111111111111111111";
const OTHER = "0x2222222222222222222222222222222222222222";
const STRANGER = "0x3333333333333333333333333333333333333333";

function padAddress(addr: string): string {
  return `0x${addr.replace(/^0x/i, "").toLowerCase().padStart(64, "0")}`;
}

function encodeUint256(n: bigint): string {
  return `0x${n.toString(16).padStart(64, "0")}`;
}

function transferLog(input: {
  from: string;
  to: string;
  amount: bigint;
  tx: string;
  block: number;
  logIndex: number;
  address?: string;
}): RpcLog {
  return {
    address: input.address ?? BASE_SEPOLIA_USDC,
    topics: [TRANSFER_TOPIC0, padAddress(input.from), padAddress(input.to)],
    data: encodeUint256(input.amount),
    transactionHash: input.tx,
    blockNumber: `0x${input.block.toString(16)}`,
    logIndex: `0x${input.logIndex.toString(16)}`,
  };
}

const blocks = {
  "0xa": { timestamp: "0x64" },
  "0xb": { timestamp: "0xc8" },
};

describe("base-extract USDC log transform", () => {
  it("maps inbound and outbound transfers for the account", () => {
    const extract = logsToExtract({
      logs: [
        transferLog({ from: OTHER, to: ACCOUNT, amount: 1_000_000n, tx: "0xaaa", block: 10, logIndex: 1 }),
        transferLog({ from: ACCOUNT, to: OTHER, amount: 250_000n, tx: "0xbbb", block: 11, logIndex: 2 }),
        transferLog({ from: OTHER, to: STRANGER, amount: 9n, tx: "0xccc", block: 11, logIndex: 3 }),
      ],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 11,
    });
    assert.equal(extract.accountId.toLowerCase(), ACCOUNT.toLowerCase());
    assert.equal(extract.railId, "base-sepolia-usdc");
    assert.equal(extract.settlements.length, 2);
    assert.equal(extract.settlements[0].amount, "1000000");
    assert.equal(extract.settlements[0].currency, "USDC");
    assert.equal(extract.settlements[0].timestampMs, 100_000);
    assert.equal(extract.settlements[1].amount, "250000");
    assert.equal(extract.settlements[1].timestampMs, 200_000);
    assert.equal(AMOUNT_RE.test(extract.settlements[0].amount), true);
  });

  it("keeps both Transfer events in one transaction", () => {
    const extract = logsToExtract({
      logs: [
        transferLog({ from: OTHER, to: ACCOUNT, amount: 5n, tx: "0xdup", block: 10, logIndex: 4 }),
        transferLog({ from: ACCOUNT, to: OTHER, amount: 2n, tx: "0xdup", block: 10, logIndex: 5 }),
      ],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements.length, 2);
    assert.notEqual(extract.settlements[0].ref, extract.settlements[1].ref);
    assert.equal(extract.settlements[0].ref.startsWith("0xdup"), true);
  });

  it("includes a zero-value transfer and keeps USDC decimals atomic", () => {
    const oneUsdc = 10n ** BigInt(USDC_DECIMALS);
    const extract = logsToExtract({
      logs: [
        transferLog({ from: OTHER, to: ACCOUNT, amount: 0n, tx: "0xzero", block: 10, logIndex: 0 }),
        transferLog({ from: OTHER, to: ACCOUNT, amount: oneUsdc, tx: "0xone", block: 10, logIndex: 1 }),
      ],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements[0].amount, "0");
    assert.equal(extract.settlements[1].amount, "1000000");
    assert.equal(extract.settlements[1].amount.includes("."), false);
    assert.equal(AMOUNT_RE.test(extract.settlements[0].amount), true);
    assert.equal(AMOUNT_RE.test(extract.settlements[1].amount), true);
  });

  it("produces settlements the audit engine already accepts", () => {
    const extract = logsToExtract({
      logs: [transferLog({ from: OTHER, to: ACCOUNT, amount: 3n, tx: "0xaud", block: 10, logIndex: 8 })],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    const report = audit({
      receipts: [],
      checkpoints: [],
      settlements: extract.settlements,
    });
    assert.equal(report.ok, false);
    assert.equal(report.findings.some((f) => f.code === "settlement-without-receipt"), true);
  });
});

function fakeRpc(opts: {
  chainId?: string;
  logs?: ReceiptLog[];
  outLogs?: ReceiptLog[];
  inLogs?: ReceiptLog[];
  blocks?: Record<string, { timestamp: string; hash?: string }>;
  receipts?: Record<string, unknown>;
  calls?: Array<{ method: string; params: unknown[] }>;
}): RpcPost {
  return async (method, params) => {
    opts.calls?.push({ method, params });
    if (method === "eth_chainId") {
      return opts.chainId ?? "0x14a34";
    }
    if (method === "eth_getLogs") {
      const filter = (params[0] ?? {}) as { topics?: unknown[] };
      const topics = filter.topics ?? [];
      if (opts.outLogs || opts.inLogs) {
        if (topics[1] != null && topics[2] == null) {
          return opts.outLogs ?? [];
        }
        if (topics[1] == null && topics[2] != null) {
          return opts.inLogs ?? [];
        }
      }
      return opts.logs ?? [];
    }
    if (method === "eth_getBlockByNumber") {
      const num = String(params[0] ?? "").toLowerCase();
      return opts.blocks?.[num] ?? opts.blocks?.[String(params[0])] ?? null;
    }
    if (method === "eth_getTransactionReceipt") {
      const hash = String(params[0] ?? "").toLowerCase();
      if (opts.receipts && Object.prototype.hasOwnProperty.call(opts.receipts, hash)) {
        return opts.receipts[hash];
      }
      return null;
    }
    throw new Error(`unexpected-rpc ${method}`);
  };
}

describe("base-extract rail id follows the USDC contract", () => {
  it("exported RAIL_ID stays the Sepolia name", () => {
    assert.equal(RAIL_ID, "base-sepolia-usdc");
  });

  it("maps Base mainnet USDC to base-usdc", () => {
    const extract = logsToExtract({
      logs: [
        transferLog({
          from: OTHER,
          to: ACCOUNT,
          amount: 1n,
          tx: "0xmain",
          block: 10,
          logIndex: 1,
          address: BASE_USDC,
        }),
      ],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
      usdc: BASE_USDC,
    });
    assert.equal(extract.railId, "base-usdc");
  });

  it("maps Base Sepolia USDC to base-sepolia-usdc", () => {
    const extract = logsToExtract({
      logs: [transferLog({ from: OTHER, to: ACCOUNT, amount: 1n, tx: "0xsep", block: 10, logIndex: 1 })],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
      usdc: BASE_SEPOLIA_USDC,
    });
    assert.equal(extract.railId, "base-sepolia-usdc");
  });

  it("refuses an unknown USDC contract instead of guessing a rail id", () => {
    assert.throws(
      () =>
        logsToExtract({
          logs: [
            transferLog({
              from: OTHER,
              to: ACCOUNT,
              amount: 1n,
              tx: "0xunk",
              block: 10,
              logIndex: 1,
              address: "0x0000000000000000000000000000000000000001",
            }),
          ],
          blocks,
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 10,
          usdc: "0x0000000000000000000000000000000000000001",
        }),
      { message: "unknown-usdc-contract" },
    );
  });

  it("uses an explicit railId when the USDC contract is not in the map", () => {
    const extract = logsToExtract({
      logs: [
        transferLog({
          from: OTHER,
          to: ACCOUNT,
          amount: 1n,
          tx: "0xexp",
          block: 10,
          logIndex: 1,
          address: "0x0000000000000000000000000000000000000001",
        }),
      ],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
      usdc: "0x0000000000000000000000000000000000000001",
      railId: "custom-usdc",
    });
    assert.equal(extract.railId, "custom-usdc");
  });

  it("fetchUsdcExtract labels mainnet USDC as base-usdc when the chain matches", async () => {
    const tx = `0x${"aa".repeat(32)}`;
    const blockHash = `0x${"bb".repeat(32)}`;
    const log = {
      ...transferLog({
        from: OTHER,
        to: ACCOUNT,
        amount: 1n,
        tx,
        block: 10,
        logIndex: 1,
        address: BASE_USDC,
      }),
      blockHash,
    };
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        chainId: "0x2105",
        logs: [log],
        blocks: { "0xa": { timestamp: "0x64", hash: blockHash } },
        receipts: {
          [tx]: {
            transactionHash: tx,
            blockHash,
            blockNumber: "0xa",
            logs: [log],
          },
        },
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
      usdc: BASE_USDC,
    });
    assert.equal(extract.railId, "base-usdc");
  });

  it("fetchUsdcExtract refuses a known USDC on the wrong chain", async () => {
    await assert.rejects(
      () =>
        fetchUsdcExtract({
          rpc: fakeRpc({
            chainId: "0x14a34",
            logs: [],
            blocks: { "0xa": { timestamp: "0x64" } },
          }),
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 10,
          usdc: BASE_USDC,
        }),
      { message: "usdc-chain-mismatch" },
    );
  });

  it("fetchUsdcExtract names a malformed eth_chainId instead of throwing a SyntaxError", async () => {
    await assert.rejects(
      () =>
        fetchUsdcExtract({
          rpc: fakeRpc({
            chainId: "bogus",
            logs: [],
            blocks: { "0xa": { timestamp: "0x64" } },
          }),
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 10,
          usdc: BASE_USDC,
        }),
      { message: "rpc-chain-id-shape" },
    );
  });
});

describe("base-extract window follows the requested block range", () => {
  it("does not collapse a wide range onto a single event timestamp", () => {
    const wide = {
      "0xa": { timestamp: "0x64" },
      "0xb": { timestamp: "0xc8" },
      "0xc": { timestamp: "0x12c" },
    };
    const extract = logsToExtract({
      logs: [transferLog({ from: OTHER, to: ACCOUNT, amount: 1n, tx: "0xlone", block: 11, logIndex: 1 })],
      blocks: wide,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 12,
    });
    assert.equal(extract.windowStartMs, 100_000);
    assert.equal(extract.windowEndMs, 300_001);
    assert.equal(extract.settlements.length, 1);
    assert.equal(extract.settlements[0].timestampMs, 200_000);
  });

  it("empty logs still take the window from the boundary blocks", () => {
    const extract = logsToExtract({
      logs: [],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 11,
    });
    assert.equal(extract.settlements.length, 0);
    assert.equal(extract.windowStartMs, 100_000);
    assert.equal(extract.windowEndMs, 200_001);
  });

  it("missing boundary block is missing-boundary-block, not a silent event window", () => {
    assert.throws(
      () =>
        logsToExtract({
          logs: [transferLog({ from: OTHER, to: ACCOUNT, amount: 1n, tx: "0xmiss", block: 10, logIndex: 1 })],
          blocks: { "0xa": { timestamp: "0x64" } },
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 20,
        }),
      { message: "missing-boundary-block 20" },
    );
  });

  it("fetchUsdcExtract reads both boundary blocks even when no Transfer fired", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        chainId: "0x14a34",
        logs: [],
        blocks: {
          "0xa": { timestamp: "0x64" },
          "0xb": { timestamp: "0xc8" },
        },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 11,
    });
    const blockCalls = calls
      .filter((c) => c.method === "eth_getBlockByNumber")
      .map((c) => String(c.params[0]).toLowerCase());
    assert.equal(blockCalls.includes("0xa"), true);
    assert.equal(blockCalls.includes("0xb"), true);
    assert.equal(extract.windowStartMs, 100_000);
    assert.equal(extract.windowEndMs, 200_001);
    assert.equal(extract.railId, "base-sepolia-usdc");
  });

  it("refuses a block range whose start is after its end", () => {
    assert.throws(
      () =>
        logsToExtract({
          logs: [],
          blocks: {
            "0xa": { timestamp: "0x64" },
            "0xc": { timestamp: "0x12c" },
          },
          account: ACCOUNT,
          fromBlock: 12,
          toBlock: 10,
        }),
      { message: "inverted-block-range 12 > 10" },
    );
  });

  it("fetchUsdcExtract refuses an inverted range before querying logs", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    await assert.rejects(
      () =>
        fetchUsdcExtract({
          rpc: fakeRpc({
            chainId: "0x14a34",
            logs: [],
            blocks: {
              "0xa": { timestamp: "0x64" },
              "0xc": { timestamp: "0x12c" },
            },
            calls,
          }),
          account: ACCOUNT,
          fromBlock: 12,
          toBlock: 10,
        }),
      { message: "inverted-block-range 12 > 10" },
    );
    assert.equal(calls.some((c) => c.method === "eth_getLogs"), false);
  });
});

describe("live-audit demo source", () => {
  const liveAudit = readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), "..", "examples", "demo", "src", "live-audit.ts"),
    "utf8",
  );

  it("does not print guarantee a second time after formatAudit", () => {
    assert.match(liveAudit, /formatAudit\(report\)/);
    // formatAudit already emits the tagged guarantee line; a second print
    // would use the TAB form (or the retired equals form).
    assert.equal(/console\.log\(`guarantee[\t=]/.test(liveAudit), false);
  });

  it("header and --usdc cover Base mainnet as well as Sepolia", () => {
    assert.match(liveAudit, /mainnet/i);
    assert.match(liveAudit, /--usdc/);
    assert.match(liveAudit, /0x833589fcd6edb6e08f4c7c32d4f71b54bda02913/i);
  });
});

const AUTH_TOPIC = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";
const OTHER_TOKEN = "0x4444444444444444444444444444444444444444";
const UNKNOWN_USDC = "0x0000000000000000000000000000000000000001";

function hex32(n: number | bigint): string {
  return `0x${BigInt(n).toString(16).padStart(64, "0")}`;
}

const TX_A = hex32(0xa1);
const TX_B = hex32(0xb2);
const BLOCK_HASH_A = hex32(0xba0);
const BLOCK_HASH_B = hex32(0xbb0);
const NONCE_A = hex32(0xc1);
const NONCE_B = hex32(0xc2);

const MASK64 = (1n << 64n) - 1n;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

function rotl64(x: bigint, n: number): bigint {
  if (n === 0) {
    return x;
  }
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

function keccakF(state: bigint[]): void {
  for (let round = 0; round < 24; round += 1) {
    const c = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x += 1) {
      c[x] = state[x]! ^ state[x + 5]! ^ state[x + 10]! ^ state[x + 15]! ^ state[x + 20]!;
    }
    const d = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x += 1) {
      d[x] = c[(x + 4) % 5]! ^ rotl64(c[(x + 1) % 5]!, 1);
    }
    for (let i = 0; i < 25; i += 1) {
      state[i] = state[i]! ^ d[i % 5]!;
    }
    const b = new Array<bigint>(25).fill(0n);
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y]!, KECCAK_ROT[x]![y]!);
      }
    }
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        state[x + 5 * y] =
          b[x + 5 * y]! ^ ((~b[((x + 1) % 5) + 5 * y]!) & b[((x + 2) % 5) + 5 * y]!);
      }
    }
    state[0] = state[0]! ^ KECCAK_RC[round]!;
  }
}

/** Ethereum Keccak-256, not SHA3-256. */
function keccak256(bytes: Uint8Array): string {
  const rate = 136;
  const state = new Array<bigint>(25).fill(0n);
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / rate) * rate || rate);
  padded.set(bytes);
  padded[bytes.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate; i += 1) {
      const lane = Math.floor(i / 8);
      state[lane] = state[lane]! ^ (BigInt(padded[off + i]!) << BigInt((i % 8) * 8));
    }
    keccakF(state);
  }
  let hex = "0x";
  for (let i = 0; i < 32; i += 1) {
    hex += Number((state[Math.floor(i / 8)]! >> BigInt((i % 8) * 8)) & 0xffn)
      .toString(16)
      .padStart(2, "0");
  }
  return hex;
}

type ReceiptLog = Omit<RpcLog, "logIndex"> & { logIndex: string | number };

function transferLog32(input: {
  from: string;
  to: string;
  amount: bigint;
  tx: string;
  block: number;
  logIndex: number | string;
  address?: string;
  blockHash?: string;
  topics?: string[];
  data?: string;
}): ReceiptLog {
  return {
    address: input.address ?? BASE_SEPOLIA_USDC,
    topics: input.topics ?? [TRANSFER_TOPIC0, padAddress(input.from), padAddress(input.to)],
    data: input.data ?? encodeUint256(input.amount),
    transactionHash: input.tx,
    blockNumber: `0x${input.block.toString(16)}`,
    logIndex: typeof input.logIndex === "number" ? `0x${input.logIndex.toString(16)}` : input.logIndex,
    blockHash: input.blockHash ?? BLOCK_HASH_A,
  };
}

function authorizationUsedLog(input: {
  authorizer: string;
  nonce: string;
  tx: string;
  block: number;
  logIndex: number | string;
  address?: string;
  blockHash?: string;
  topics?: string[];
  data?: string;
}): ReceiptLog {
  return {
    address: input.address ?? BASE_SEPOLIA_USDC,
    topics: input.topics ?? [AUTH_TOPIC, padAddress(input.authorizer), input.nonce],
    data: input.data ?? "0x",
    transactionHash: input.tx,
    blockNumber: `0x${input.block.toString(16)}`,
    logIndex: typeof input.logIndex === "number" ? `0x${input.logIndex.toString(16)}` : input.logIndex,
    blockHash: input.blockHash ?? BLOCK_HASH_A,
  };
}

function receiptOf(
  tx: string,
  logs: ReceiptLog[],
  over: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    transactionHash: tx,
    blockHash: BLOCK_HASH_A,
    blockNumber: "0xa",
    logs,
    ...over,
  };
}

function pairedExtractInput(over: {
  logs?: ReceiptLog[];
  receipts?: Record<string, unknown>;
  blocks?: Record<string, { timestamp: string; hash?: string }>;
  usdc?: string;
  railId?: string;
  account?: string;
} = {}) {
  const auth = authorizationUsedLog({
    authorizer: OTHER,
    nonce: NONCE_A,
    tx: TX_A,
    block: 10,
    logIndex: 4,
  });
  const xfer = transferLog32({
    from: OTHER,
    to: ACCOUNT,
    amount: 1_000_000n,
    tx: TX_A,
    block: 10,
    logIndex: 5,
  });
  return {
    logs: over.logs ?? [xfer],
    blocks: over.blocks ?? { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
    account: over.account ?? ACCOUNT,
    fromBlock: 10,
    toBlock: 10,
    usdc: over.usdc,
    railId: over.railId,
    receipts: over.receipts ?? { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
  };
}

function callLogsToExtract(input: Record<string, unknown>) {
  return logsToExtract(input as Parameters<typeof logsToExtract>[0]);
}

function receiptCalls(calls: Array<{ method: string; params: unknown[] }>): unknown[][] {
  return calls.filter((c) => c.method === "eth_getTransactionReceipt").map((c) => c.params);
}

function flipCase(hex: string): string {
  return hex.replace(/[a-f]/gi, (ch) => (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase()));
}

describe("base-extract topic constants", () => {
  it("TRANSFER_TOPIC0 is Ethereum Keccak-256 of Transfer(address,address,uint256)", () => {
    const digest = keccak256(new TextEncoder().encode("Transfer(address,address,uint256)"));
    assert.equal(digest, TRANSFER_TOPIC0);
    assert.notEqual(digest, "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ee");
  });

  it("AUTHORIZATION_USED_TOPIC0 is Ethereum Keccak-256 of AuthorizationUsed(address,bytes32)", async () => {
    const digest = keccak256(new TextEncoder().encode("AuthorizationUsed(address,bytes32)"));
    assert.equal(digest, AUTH_TOPIC);
    const mod = await import("@cedulon/base-extract");
    assert.equal((mod as { AUTHORIZATION_USED_TOPIC0?: string }).AUTHORIZATION_USED_TOPIC0, AUTH_TOPIC);
  });
});

describe("logsToExtract without receipts stays on the previous path", () => {
  it("canonical JSON of a mixed inbound and outbound extract matches the previous release", () => {
    const extract = logsToExtract({
      logs: [
        transferLog({ from: OTHER, to: ACCOUNT, amount: 1_000_000n, tx: "0xaaa", block: 10, logIndex: 1 }),
        transferLog({ from: ACCOUNT, to: OTHER, amount: 250_000n, tx: "0xbbb", block: 11, logIndex: 2 }),
        transferLog({ from: OTHER, to: STRANGER, amount: 9n, tx: "0xccc", block: 11, logIndex: 3 }),
      ],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 11,
    });
    assert.equal(
      canonical(extract),
      '{"accountId":"0x1111111111111111111111111111111111111111","railId":"base-sepolia-usdc","settlements":[{"amount":"1000000","currency":"USDC","ref":"0xaaa:1","timestampMs":100000},{"amount":"250000","currency":"USDC","ref":"0xbbb:2","timestampMs":200000}],"windowEndMs":200001,"windowStartMs":100000}',
    );
  });

  it("canonical JSON of an empty extract matches the previous release", () => {
    const extract = logsToExtract({
      logs: [],
      blocks,
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 11,
    });
    assert.equal(
      canonical(extract),
      '{"accountId":"0x1111111111111111111111111111111111111111","railId":"base-sepolia-usdc","settlements":[],"windowEndMs":200001,"windowStartMs":100000}',
    );
  });

  it("missing-boundary-block stays the previous error when receipts are left out", () => {
    assert.throws(
      () =>
        logsToExtract({
          logs: [transferLog({ from: OTHER, to: ACCOUNT, amount: 1n, tx: "0xmiss", block: 10, logIndex: 1 })],
          blocks: { "0xa": { timestamp: "0x64" } },
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 20,
        }),
      { message: "missing-boundary-block 20" },
    );
  });

  it("missing-block stays the previous error when receipts are left out", () => {
    assert.throws(
      () =>
        logsToExtract({
          logs: [transferLog({ from: OTHER, to: ACCOUNT, amount: 1n, tx: "0xmb", block: 12, logIndex: 1 })],
          blocks,
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 11,
        }),
      { message: "missing-block 0xc" },
    );
  });

  it("inverted-block-range stays the previous error when receipts are left out", () => {
    assert.throws(
      () =>
        logsToExtract({
          logs: [],
          blocks,
          account: ACCOUNT,
          fromBlock: 12,
          toBlock: 10,
        }),
      { message: "inverted-block-range 12 > 10" },
    );
  });
});

describe("fetchUsdcExtract receipt calls", () => {
  it("writes both members for Base Sepolia USDC and asks one receipt per transaction", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 7n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        chainId: "0x14a34",
        logs: [xfer],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements.length, 1);
    assert.equal(extract.settlements[0]?.authorizer, OTHER.toLowerCase());
    assert.equal(extract.settlements[0]?.authorizationNonce, NONCE_A);
    assert.deepEqual(receiptCalls(calls), [[TX_A]]);
  });

  it("writes both members for Base USDC and asks one receipt per transaction", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      address: BASE_USDC,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 7n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
      address: BASE_USDC,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        chainId: "0x2105",
        logs: [xfer],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
      usdc: BASE_USDC,
    });
    assert.equal(extract.railId, "base-usdc");
    assert.equal(extract.settlements[0]?.authorizer, OTHER.toLowerCase());
    assert.equal(extract.settlements[0]?.authorizationNonce, NONCE_A);
    assert.deepEqual(receiptCalls(calls), [[TX_A]]);
  });

  it("asks one receipt when one transaction holds two kept transfers", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const auth1 = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 1,
    });
    const xfer1 = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 2,
    });
    const auth2 = authorizationUsedLog({
      authorizer: ACCOUNT,
      nonce: NONCE_B,
      tx: TX_A,
      block: 10,
      logIndex: 3,
    });
    const xfer2 = transferLog32({
      from: ACCOUNT,
      to: OTHER,
      amount: 2n,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        logs: [xfer1, xfer2],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth1, xfer1, auth2, xfer2]) },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements.length, 2);
    assert.equal(extract.settlements[0]?.authorizationNonce, NONCE_A);
    assert.equal(extract.settlements[1]?.authorizationNonce, NONCE_B);
    assert.equal(receiptCalls(calls).length, 1);
  });

  it("asks no receipt when the result is empty", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    await fetchUsdcExtract({
      rpc: fakeRpc({
        logs: [],
        blocks: { "0xa": { timestamp: "0x64" } },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(receiptCalls(calls).length, 0);
  });

  it("asks no receipt when the account filter keeps nothing", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const xfer = transferLog32({
      from: OTHER,
      to: STRANGER,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 1,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        logs: [xfer],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements.length, 0);
    assert.equal(receiptCalls(calls).length, 0);
  });

  it("asks no receipt for a kept Transfer from another address than the configured one", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 1,
      address: OTHER_TOKEN,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        logs: [xfer],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements.length, 1);
    assert.equal("authorizer" in extract.settlements[0]!, false);
    assert.equal("authorizationNonce" in extract.settlements[0]!, false);
    assert.equal(receiptCalls(calls).length, 0);
  });

  it("asks no receipt for an unknown contract with railId", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const xfer = transferLog({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: "0xunk2",
      block: 10,
      logIndex: 1,
      address: UNKNOWN_USDC,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        logs: [xfer],
        blocks: { "0xa": { timestamp: "0x64" } },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
      usdc: UNKNOWN_USDC,
      railId: "custom-usdc",
    });
    assert.equal(extract.railId, "custom-usdc");
    assert.equal(extract.settlements.length, 1);
    assert.equal(receiptCalls(calls).length, 0);
  });
});

describe("authorization pairing conditions", () => {
  it("pairs when the configured USDC address is written without 0x", async () => {
    const usdc = BASE_SEPOLIA_USDC.slice(2);
    const input = pairedExtractInput({ usdc });
    assert.equal(callLogsToExtract(input).settlements[0]?.authorizationNonce, NONCE_A);
    const fetched = await fetchUsdcExtract({
      rpc: fakeRpc({ logs: input.logs, blocks: input.blocks, receipts: input.receipts }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
      usdc,
    });
    assert.equal(fetched.settlements[0]?.authorizationNonce, NONCE_A);
  });

  it("leaves the members out for AuthorizationCanceled, which has the same form", () => {
    const { logs } = pairedExtractInput();
    const canceled = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      topics: [
        keccak256(new TextEncoder().encode("AuthorizationCanceled(address,bytes32)")),
        padAddress(OTHER),
        NONCE_A,
      ],
    });
    const receipts = { [TX_A]: receiptOf(TX_A, [canceled, logs[0]!]) };
    const row = callLogsToExtract(pairedExtractInput({ receipts })).settlements[0]!;
    assert.deepEqual(Object.keys(row).sort(), ["amount", "currency", "ref", "timestampMs"]);
  });

  it("leaves the members out when both words of the pair carry the same non-zero padding", () => {
    const [auth, xfer] = (pairedExtractInput().receipts[TX_A] as { logs: ReceiptLog[] }).logs;
    const word = `0x${"0".repeat(23)}1${OTHER.slice(2).toLowerCase()}`;
    const logs = [
      { ...auth!, topics: [AUTH_TOPIC, word, NONCE_A] },
      { ...xfer!, topics: [TRANSFER_TOPIC0, word, padAddress(ACCOUNT)] },
    ];
    const receipts = { [TX_A]: receiptOf(TX_A, logs) };
    const row = callLogsToExtract(pairedExtractInput({ logs: [logs[1]!], receipts })).settlements[0]!;
    assert.deepEqual(Object.keys(row).sort(), ["amount", "currency", "ref", "timestampMs"]);
  });

  it("asks nothing of the receipts for a contract that is not in the address map", () => {
    const { logs } = pairedExtractInput();
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [{ ...logs[0]!, address: OTHER }],
        receipts: {},
        usdc: OTHER,
        railId: "other-rail",
      }),
    );
    assert.equal(extract.settlements.length, 1);
    assert.equal(extract.settlements[0]?.authorizer, undefined);
  });

  it("checks a receipt once, however many transfers its transaction holds", () => {
    const logs: ReceiptLog[] = [];
    for (let i = 0; i < 6; i += 1) {
      logs.push(
        transferLog32({ from: OTHER, to: ACCOUNT, amount: 1n, tx: TX_A, block: 10, logIndex: i }),
      );
    }
    let reads = 0;
    const receipt = receiptOf(TX_A, logs);
    Object.defineProperty(receipt, "logs", {
      get: () => {
        reads += 1;
        return logs;
      },
    });
    const extract = callLogsToExtract(pairedExtractInput({ logs, receipts: { [TX_A]: receipt } }));
    assert.equal(extract.settlements.length, 6);
    assert.equal(reads, 1);
  });

  it("pairs AuthorizationUsed directly before the Transfer", () => {
    const extract = callLogsToExtract(pairedExtractInput());
    assert.equal(extract.settlements[0]?.authorizer, OTHER.toLowerCase());
    assert.equal(extract.settlements[0]?.authorizationNonce, NONCE_A);
  });

  it("leaves the members out when another event sits before the Transfer", () => {
    const other = {
      ...transferLog32({ from: OTHER, to: STRANGER, amount: 1n, tx: TX_A, block: 10, logIndex: 4 }),
      topics: [hex32(0x99), padAddress(OTHER), padAddress(STRANGER)],
    };
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [other, xfer]) },
      }),
    );
    assert.equal(extract.settlements.length, 1);
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the Transfer is the first log at block-wide index 0", () => {
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 0,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the Transfer is the first log at block-wide index 43", () => {
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 43,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when another contract emits AuthorizationUsed before the USDC Transfer", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      address: OTHER_TOKEN,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
    assert.equal("authorizationNonce" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the authorizer is not the Transfer from", () => {
    const auth = authorizationUsedLog({
      authorizer: STRANGER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("does not pair AuthorizationUsed two places before the Transfer", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 3,
    });
    const mid = transferLog32({
      from: OTHER,
      to: STRANGER,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, mid, xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("does not pair AuthorizationUsed that sits after the Transfer", () => {
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [xfer, auth]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("pairs only direct neighbours when two authorizations share a transaction", () => {
    const auth1 = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 1,
    });
    const xfer1 = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 2,
    });
    const unrelated = transferLog32({
      from: STRANGER,
      to: OTHER,
      amount: 3n,
      tx: TX_A,
      block: 10,
      logIndex: 3,
    });
    const auth2 = authorizationUsedLog({
      authorizer: ACCOUNT,
      nonce: NONCE_B,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer2 = transferLog32({
      from: ACCOUNT,
      to: OTHER,
      amount: 2n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer1, xfer2],
        receipts: { [TX_A]: receiptOf(TX_A, [auth1, xfer1, unrelated, auth2, xfer2]) },
      }),
    );
    assert.equal(extract.settlements[0]?.authorizationNonce, NONCE_A);
    assert.equal(extract.settlements[1]?.authorizationNonce, NONCE_B);
    assert.equal(extract.settlements[0]?.authorizer, OTHER.toLowerCase());
    assert.equal(extract.settlements[1]?.authorizer, ACCOUNT.toLowerCase());
  });
});

describe("fetchUsdcExtract join of the two range answers", () => {
  it("writes members for an incoming transfer", async () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 4n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        inLogs: [xfer],
        outLogs: [],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements[0]?.authorizationNonce, NONCE_A);
  });

  it("writes members for an outgoing transfer", async () => {
    const auth = authorizationUsedLog({
      authorizer: ACCOUNT,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: ACCOUNT,
      to: OTHER,
      amount: 4n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        outLogs: [xfer],
        inLogs: [],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements[0]?.authorizer, ACCOUNT.toLowerCase());
    assert.equal(extract.settlements[0]?.authorizationNonce, NONCE_A);
  });

  it("joins a self-transfer returned twice in two spellings into one record and one receipt call", async () => {
    const calls: Array<{ method: string; params: unknown[] }> = [];
    const auth = authorizationUsedLog({
      authorizer: ACCOUNT,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 10,
    });
    const lower = transferLog32({
      from: ACCOUNT,
      to: ACCOUNT,
      amount: 4n,
      tx: TX_A,
      block: 10,
      logIndex: 11,
    });
    const upper = {
      ...lower,
      transactionHash: TX_A.toUpperCase().replace("0X", "0x"),
      logIndex: "0xB",
      blockNumber: "0xA",
      address: BASE_SEPOLIA_USDC.toUpperCase().replace("0X", "0x"),
      topics: lower.topics.map((t) => flipCase(t)),
      data: flipCase(lower.data),
      blockHash: BLOCK_HASH_A.toUpperCase().replace("0X", "0x"),
    };
    const extract = await fetchUsdcExtract({
      rpc: fakeRpc({
        outLogs: [upper],
        inLogs: [lower],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth, lower]) },
        calls,
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(extract.settlements.length, 1);
    assert.equal(extract.settlements[0]?.ref, `${TX_A}:11`);
    assert.equal(receiptCalls(calls).length, 1);
  });

  it("names conflicting-log when the two range answers share an identity and differ", async () => {
    const left = transferLog32({
      from: ACCOUNT,
      to: ACCOUNT,
      amount: 4n,
      tx: TX_A,
      block: 10,
      logIndex: 11,
    });
    const right = transferLog32({
      from: ACCOUNT,
      to: ACCOUNT,
      amount: 5n,
      tx: TX_A,
      block: 10,
      logIndex: 11,
    });
    await assert.rejects(
      () =>
        fetchUsdcExtract({
          rpc: fakeRpc({
            outLogs: [left],
            inLogs: [right],
            blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
            receipts: { [TX_A]: receiptOf(TX_A, [left]) },
          }),
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 10,
        }),
      { message: `conflicting-log ${TX_A}:11` },
    );
  });

  const twoAnswers = (over: Partial<ReceiptLog>) => {
    const left = transferLog32({
      from: ACCOUNT,
      to: ACCOUNT,
      amount: 4n,
      tx: TX_A,
      block: 10,
      logIndex: 11,
    });
    return fetchUsdcExtract({
      rpc: fakeRpc({
        outLogs: [left],
        inLogs: [{ ...left, ...over }],
        blocks: {
          "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A },
          "0xb": { timestamp: "0x66", hash: BLOCK_HASH_A },
        },
        receipts: { [TX_A]: receiptOf(TX_A, [left]) },
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 11,
    });
  };
  const selfTopics = [TRANSFER_TOPIC0, padAddress(ACCOUNT), padAddress(ACCOUNT)];
  const conflicts: Array<[string, Partial<ReceiptLog>]> = [
    ["the address", { address: OTHER }],
    ["one topic", { topics: [TRANSFER_TOPIC0, padAddress(ACCOUNT), padAddress(OTHER)] }],
    ["the number of topics", { topics: [...selfTopics, padAddress(ACCOUNT)] }],
    ["the block number", { blockNumber: "0xb" }],
    ["the block number, one of them not a number", { blockNumber: "0xzz" }],
    ["the block hash", { blockHash: BLOCK_HASH_B }],
    ["the block hash, one of them absent", { blockHash: undefined }],
    ["data, one of them not hexadecimal", { data: "0xzz" }],
  ];
  for (const [what, over] of conflicts) {
    it(`names conflicting-log when the two range answers differ in ${what}`, async () => {
      await assert.rejects(() => twoAnswers(over), { message: `conflicting-log ${TX_A}:11` });
    });
  }

  it("keeps apart or joins values that cannot be read by their text", async () => {
    const other = { address: `0x${"5".repeat(40)}` };
    const answers = (left: Partial<ReceiptLog>, right: Partial<ReceiptLog>) => {
      const log = transferLog32({
        from: ACCOUNT,
        to: ACCOUNT,
        amount: 4n,
        tx: TX_A,
        block: 10,
        logIndex: 11,
      });
      return fetchUsdcExtract({
        rpc: fakeRpc({
          outLogs: [{ ...log, ...other, ...left }],
          inLogs: [{ ...log, ...other, ...right }],
          blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        }),
        account: ACCOUNT,
        fromBlock: 10,
        toBlock: 10,
      });
    };
    assert.equal((await answers({ logIndex: "0xzz" }, { logIndex: "0xyy" })).settlements.length, 2);
    for (const [left, right] of [["0xZZ", "0xzz"], ["0xzz", "0xZZ"]]) {
      const joined = await answers({ blockHash: left }, { blockHash: right });
      assert.equal(joined.settlements.length, 1);
    }
    await assert.rejects(() => answers({ blockHash: "0xzz" }, { blockHash: "0xyy" }), {
      message: `conflicting-log ${TX_A}:11`,
    });
  });

  it("joins two equal range answers into one record", async () => {
    assert.equal((await twoAnswers({})).settlements.length, 1);
  });
});

describe("letter case, index spelling and shuffled receipt logs", () => {
  it("gives the same extract when the two range answers differ only in letter case", async () => {
    const auth = authorizationUsedLog({
      authorizer: ACCOUNT,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 10,
    });
    const lower = transferLog32({
      from: ACCOUNT,
      to: ACCOUNT,
      amount: 0xabcdn,
      tx: TX_A,
      block: 10,
      logIndex: 11,
    });
    const cased = {
      ...lower,
      transactionHash: flipCase(TX_A),
      blockHash: flipCase(BLOCK_HASH_A),
      address: flipCase(BASE_SEPOLIA_USDC),
      topics: lower.topics.map((t) => flipCase(t)),
      data: flipCase(lower.data),
      logIndex: "0xB",
      blockNumber: "0xA",
    };
    const a = await fetchUsdcExtract({
      rpc: fakeRpc({
        outLogs: [lower],
        inLogs: [lower],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth, lower]) },
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    const b = await fetchUsdcExtract({
      rpc: fakeRpc({
        outLogs: [cased],
        inLogs: [lower],
        blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
        receipts: { [TX_A]: receiptOf(TX_A, [auth, lower]) },
      }),
      account: ACCOUNT,
      fromBlock: 10,
      toBlock: 10,
    });
    assert.equal(canonical(a), canonical(b));
  });

  it("gives the same extract when the Transfer and its receipt copy differ only in letter case", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 0xabcdn,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const casedXfer = {
      ...xfer,
      transactionHash: flipCase(TX_A),
      blockHash: flipCase(BLOCK_HASH_A),
      address: flipCase(BASE_SEPOLIA_USDC),
      topics: xfer.topics.map((t) => flipCase(t)),
      data: flipCase(xfer.data),
    };
    const casedAuth = {
      ...auth,
      transactionHash: flipCase(TX_A),
      blockHash: flipCase(BLOCK_HASH_A),
      address: flipCase(BASE_SEPOLIA_USDC),
      topics: auth.topics.map((t) => flipCase(t)),
    };
    assert.notEqual(casedXfer.data, xfer.data);
    const plain = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    const turned = callLogsToExtract(
      pairedExtractInput({
        logs: [casedXfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal(canonical(turned), canonical(plain));
    const mixed = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: {
          [TX_A]: receiptOf(TX_A, [casedAuth, casedXfer], {
            transactionHash: flipCase(TX_A),
            blockHash: flipCase(BLOCK_HASH_A),
          }),
        },
        blocks: { "0xa": { timestamp: "0x64", hash: flipCase(BLOCK_HASH_A) } },
      }),
    );
    assert.equal(canonical(plain), canonical(mixed));
  });

  it("treats 0x0a, 0xA and 10 as one logIndex", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 9,
    });
    const xferHex = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 4n,
      tx: TX_A,
      block: 10,
      logIndex: "0x0a",
    });
    const xferShort = { ...xferHex, logIndex: "0xA" };
    const receiptXfer = { ...xferHex, logIndex: 10 };
    const a = callLogsToExtract(
      pairedExtractInput({
        logs: [xferHex],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, receiptXfer]) },
      }),
    );
    const b = callLogsToExtract(
      pairedExtractInput({
        logs: [xferShort],
        receipts: { [TX_A]: receiptOf(TX_A, [{ ...auth, logIndex: 9 }, receiptXfer]) },
      }),
    );
    assert.equal(canonical(a), canonical(b));
    assert.equal(a.settlements[0]?.ref, `${TX_A}:10`);
  });

  it("gives the same extract when receipt logs are shuffled", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 4n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const ordered = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    const shuffled = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [xfer, auth]) },
      }),
    );
    assert.equal(canonical(ordered), canonical(shuffled));
  });
});

describe("one block, one hash", () => {
  const twoPayments = (hashOfSecond: string) => {
    const logs: ReceiptLog[] = [];
    const receipts: Record<string, unknown> = {};
    for (const [tx, blockNumber, blockHash] of [
      [TX_A, "0x0a", BLOCK_HASH_A],
      [TX_B, "10", hashOfSecond],
    ] as const) {
      const at = { tx, block: 10, blockHash };
      const auth = authorizationUsedLog({ ...at, authorizer: OTHER, nonce: NONCE_A, logIndex: 4 });
      const xfer = transferLog32({ ...at, from: OTHER, to: ACCOUNT, amount: 1n, logIndex: 5 });
      logs.push({ ...xfer, blockNumber });
      receipts[tx] = receiptOf(tx, [auth, xfer], { blockHash });
    }
    return { logs, receipts };
  };
  const answering = (hashes: string[], input: ReturnType<typeof twoPayments>) => {
    let asked = 0;
    const inner = fakeRpc({ ...input, blocks: { "0xa": { timestamp: "0x64" } } });
    const rpc: RpcPost = async (method, params) => {
      if (method !== "eth_getBlockByNumber") {
        return inner(method, params);
      }
      const hash = hashes[Math.min(asked, hashes.length - 1)];
      asked += 1;
      return { timestamp: "0x64", hash };
    };
    return { rpc, asked: () => asked };
  };
  const range = { account: ACCOUNT, fromBlock: 10, toBlock: 10 };

  it("asks once for a block whose number is written in two ways", async () => {
    const node = answering([BLOCK_HASH_A], twoPayments(BLOCK_HASH_A));
    const extract = await fetchUsdcExtract({ rpc: node.rpc, ...range });
    assert.equal(extract.settlements.filter((row) => row.authorizationNonce).length, 2);
    assert.equal(node.asked(), 1);
  });

  it("does not accept two hashes for one block number", async () => {
    const node = answering([BLOCK_HASH_A, BLOCK_HASH_B], twoPayments(BLOCK_HASH_B));
    await assert.rejects(() => fetchUsdcExtract({ rpc: node.rpc, ...range }), {
      message: `receipt-log-mismatch ${TX_B}`,
    });
  });

  it("finds a block by its number in a direct call and names a second reading of it", () => {
    const input = { ...twoPayments(BLOCK_HASH_A), ...range };
    const block = { timestamp: "0x64", hash: BLOCK_HASH_A };
    for (const blocks of [{ "0xa": block }, { "0x0A": block, "10": { ...block, timestamp: "100" } }]) {
      assert.equal(callLogsToExtract({ ...input, blocks }).settlements.length, 2);
    }
    for (const over of [{ hash: BLOCK_HASH_B }, { hash: undefined }, { timestamp: "0x65" }]) {
      const blocks = { "0xa": block, "10": { ...block, ...over } };
      assert.throws(() => callLogsToExtract({ ...input, blocks }), {
        message: "conflicting-block 10",
      });
    }
    const beside = { "0xa": block, note: { timestamp: "0x1" }, latest: { timestamp: "0x2" } };
    assert.equal(callLogsToExtract({ ...input, blocks: beside }).settlements.length, 2);
  });
});

describe("configured contract address", () => {
  const cut = [`0x${"f".repeat(24)}${BASE_SEPOLIA_USDC.slice(2)}`, BASE_SEPOLIA_USDC.replace("0x0", "0x")];

  it("refuses an address that only cutting or padding turns into a known one", async () => {
    for (const usdc of cut) {
      for (const railId of [undefined, "own-rail"]) {
        const input = pairedExtractInput({ usdc, railId });
        const refused = { message: "unknown-usdc-contract" };
        assert.throws(() => callLogsToExtract(input), refused);
        const rpc = fakeRpc({ logs: input.logs, blocks: input.blocks, receipts: input.receipts });
        const range = { account: ACCOUNT, fromBlock: 10, toBlock: 10 };
        await assert.rejects(() => fetchUsdcExtract({ rpc, ...range, usdc, railId }), refused);
      }
    }
  });

  it("is not read before the earlier errors when receipts are left out", () => {
    const { receipts: _left, ...input } = pairedExtractInput();
    const logs = [{ ...input.logs[0]!, blockNumber: "0xc" }];
    assert.throws(() => callLogsToExtract({ ...input, logs, usdc: 17 }), {
      message: "missing-block 0xc",
    });
  });
});

describe("receipt error table", () => {
  it("names missing-receipt when the node answers null", async () => {
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 1,
    });
    await assert.rejects(
      () =>
        fetchUsdcExtract({
          rpc: fakeRpc({
            logs: [xfer],
            blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_A } },
            receipts: { [TX_A]: null },
          }),
          account: ACCOUNT,
          fromBlock: 10,
          toBlock: 10,
        }),
      { message: `missing-receipt ${TX_A}` },
    );
  });

  it("names missing-receipt when the map has no entry", () => {
    assert.throws(() => callLogsToExtract(pairedExtractInput({ receipts: {} })), {
      message: `missing-receipt ${TX_A}`,
    });
  });

  it("names missing-receipt when only the prototype of the map has the name", () => {
    const { logs } = pairedExtractInput();
    const input = pairedExtractInput({
      logs: [{ ...logs[0]!, transactionHash: "constructor" }],
      receipts: {},
    });
    assert.throws(() => callLogsToExtract(input), { message: "missing-receipt constructor" });
  });

  it("reads receipts from a Map as from an object", () => {
    const input = pairedExtractInput();
    const asMap = { ...input, receipts: new Map(Object.entries(input.receipts)) };
    assert.equal(canonical(callLogsToExtract(asMap)), canonical(callLogsToExtract(input)));
    assert.throws(() => callLogsToExtract({ ...input, receipts: new Map() }), {
      message: `missing-receipt ${TX_A}`,
    });
  });

  it("names receipt-shape when the receipt has no logs array", () => {
    const input = pairedExtractInput();
    const receipt = { ...(input.receipts[TX_A] as Record<string, unknown>) };
    delete receipt.logs;
    assert.throws(() => callLogsToExtract({ ...input, receipts: { [TX_A]: receipt } }), {
      message: `receipt-shape ${TX_A}`,
    });
  });

  it("names receipt-shape when log indices 7 and 9 leave a gap", () => {
    const a = transferLog32({ from: OTHER, to: STRANGER, amount: 1n, tx: TX_A, block: 10, logIndex: 7 });
    const xfer = transferLog32({ from: OTHER, to: ACCOUNT, amount: 1n, tx: TX_A, block: 10, logIndex: 9 });
    assert.throws(
      () =>
        callLogsToExtract(
          pairedExtractInput({
            logs: [xfer],
            receipts: { [TX_A]: receiptOf(TX_A, [a, xfer]) },
          }),
        ),
      { message: `receipt-shape ${TX_A}` },
    );
  });

  it("names receipt-shape when 0xA and 10 name one logIndex twice", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: "0xA",
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 10,
    });
    const dup = { ...xfer, logIndex: "0xA" };
    assert.throws(
      () =>
        callLogsToExtract(
          pairedExtractInput({
            logs: [xfer],
            receipts: { [TX_A]: receiptOf(TX_A, [auth, dup]) },
          }),
        ),
      { message: `receipt-shape ${TX_A}` },
    );
  });

  const shapeFault = (logs: unknown[], over: Record<string, unknown> = {}, xfer?: ReceiptLog) => {
    const input = pairedExtractInput(xfer === undefined ? {} : { logs: [xfer] });
    const receipts = { [TX_A]: receiptOf(TX_A, logs as ReceiptLog[], over) };
    assert.throws(() => callLogsToExtract({ ...input, receipts }), {
      message: `receipt-shape ${TX_A}`,
    });
  };
  const goodPair = () => {
    const input = pairedExtractInput();
    return [...(input.receipts[TX_A] as { logs: ReceiptLog[] }).logs] as [ReceiptLog, ReceiptLog];
  };

  it("names receipt-shape for each absent or malformed field of a receipt log", () => {
    const bad: Record<string, unknown[]> = {
      address: [undefined, null, 5, "", BASE_SEPOLIA_USDC.slice(2)],
      topics: [undefined, null, "0x", [null], [AUTH_TOPIC.slice(2)]],
      data: [undefined, null, "", "0x0", "0xzz", "12"],
      transactionHash: [undefined, null, TX_A.slice(2), `${TX_A}00`],
      blockHash: [undefined, null, BLOCK_HASH_A.slice(0, -2)],
      blockNumber: [undefined, null, "", "0x", "0xzz", " 10", "1e1", "10.0", -1, 10n],
      logIndex: [undefined, null, "", "0x", "0xzz", " 4", "4.0", "-4", 4n],
    };
    for (const [field, values] of Object.entries(bad)) {
      for (const value of values) {
        const [auth, xfer] = goodPair();
        shapeFault([{ ...auth, [field]: value }, xfer]);
      }
    }
    for (const entry of [null, undefined, 5, "log", []]) {
      shapeFault([entry, goodPair()[1]]);
    }
  });

  it("names receipt-shape for each absent or malformed field of the receipt", () => {
    for (const value of [undefined, null, "", "0x", "0xzz", 5.5]) {
      shapeFault(goodPair(), { transactionHash: value });
      shapeFault(goodPair(), { blockHash: value });
      shapeFault(goodPair(), { blockNumber: value });
    }
    for (const receipt of ["receipt", 5, []]) {
      const input = { ...pairedExtractInput(), receipts: { [TX_A]: receipt } };
      assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
    }
  });

  it("names receipt-shape for an index out of range even when the span hides it", () => {
    const [auth, xfer] = goodPair();
    shapeFault([{ ...auth, logIndex: -1 }, { ...xfer, logIndex: 0 }], {}, { ...xfer, logIndex: 0 });
    const second = { ...xfer, logIndex: 1 };
    shapeFault([{ ...auth, logIndex: "0xzz" }, second], {}, second);
    shapeFault([auth, { ...auth, logIndex: 4.5 }, xfer, { ...auth, logIndex: 7 }]);
    const top = Number.MAX_SAFE_INTEGER;
    for (const above of [top + 1, "0x20000000000000", "9007199254740992"]) {
      const last = { ...xfer, logIndex: `0x${top.toString(16)}` };
      shapeFault([{ ...auth, logIndex: top - 1 }, last, { ...auth, logIndex: above }], {}, last);
    }
  });

  it("names receipt-log-mismatch when the whole receipt is of another transaction or block", () => {
    const wrong: Array<Partial<ReceiptLog>> = [
      { transactionHash: hex32(0x77) },
      { blockHash: BLOCK_HASH_B },
      { blockNumber: "0xb" },
    ];
    const mismatch = { message: `receipt-log-mismatch ${TX_A}` };
    for (const over of wrong) {
      const logs = goodPair().map((log) => ({ ...log, ...over }));
      const receipts = { [TX_A]: receiptOf(TX_A, logs, over) };
      assert.throws(() => callLogsToExtract(pairedExtractInput({ receipts })), mismatch);
      const [auth, xfer] = goodPair();
      const oneLog = { [TX_A]: receiptOf(TX_A, [{ ...auth, ...over }, xfer]) };
      assert.throws(() => callLogsToExtract(pairedExtractInput({ receipts: oneLog })), mismatch);
    }
  });

  it("names receipt-log-mismatch when the receipt does not hold the Transfer", () => {
    const [auth, xfer] = goodPair();
    const mismatch = { message: `receipt-log-mismatch ${TX_A}` };
    for (const logs of [[], [auth], [{ ...xfer, logIndex: 6 }]]) {
      const receipts = { [TX_A]: receiptOf(TX_A, logs) };
      assert.throws(() => callLogsToExtract(pairedExtractInput({ receipts })), mismatch);
    }
    const four = { ...xfer, topics: [...xfer.topics, padAddress(OTHER)] };
    assert.throws(() => callLogsToExtract(pairedExtractInput({ logs: [four] })), mismatch);
    for (const over of [{ logIndex: "0xzz" }, { blockNumber: "10", blockHash: "0xzz" }]) {
      const input = pairedExtractInput({ logs: [{ ...xfer, ...over }] });
      const blocks = { ...input.blocks, "10": input.blocks["0xa"]! };
      assert.throws(() => callLogsToExtract({ ...input, blocks }), mismatch);
    }
  });

  it("names receipt-shape when a logIndex is negative", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[1] = { ...receipt.logs[1]!, logIndex: -1 };
    assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
  });

  it("names receipt-shape when a logIndex is fractional", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[1] = { ...receipt.logs[1]!, logIndex: 5.5 };
    assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
  });

  it("names receipt-shape when a logIndex is not a safe integer", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[1] = { ...receipt.logs[1]!, logIndex: Number.MAX_SAFE_INTEGER + 1 };
    assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
  });

  it("names receipt-shape when the nonce topic has 31 octets", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: `0x${"11".repeat(31)}`,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    assert.throws(
      () =>
        callLogsToExtract(
          pairedExtractInput({
            logs: [xfer],
            receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
          }),
        ),
      { message: `receipt-shape ${TX_A}` },
    );
  });

  it("names receipt-shape when the nonce topic holds a character that is not hexadecimal", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: `0x${"11".repeat(31)}zz`,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    assert.throws(
      () =>
        callLogsToExtract(
          pairedExtractInput({
            logs: [xfer],
            receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
          }),
        ),
      { message: `receipt-shape ${TX_A}` },
    );
  });

  it("names receipt-shape when a receipt log address has 19 octets", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[0] = { ...receipt.logs[0]!, address: `0x${"11".repeat(19)}` };
    assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
  });

  it("names receipt-shape when a receipt log address holds a character that is not hexadecimal", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[0] = { ...receipt.logs[0]!, address: `0x${"11".repeat(19)}zz` };
    assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
  });

  it("names receipt-shape when a receipt log has no block hash", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    const log = { ...receipt.logs[0]! };
    delete log.blockHash;
    receipt.logs[0] = log;
    assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
  });

  it("names receipt-log-mismatch when the kept Transfer has no block hash", () => {
    const input = pairedExtractInput();
    const log = { ...(input.logs[0] as ReceiptLog) };
    delete log.blockHash;
    assert.throws(() => callLogsToExtract({ ...input, logs: [log] }), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when the block read for the time has no hash", () => {
    const input = pairedExtractInput({
      blocks: { "0xa": { timestamp: "0x64" } },
    });
    assert.throws(() => callLogsToExtract(input), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when the receipt names the same block number with another hash", () => {
    const input = pairedExtractInput();
    const receipt = { ...(input.receipts[TX_A] as Record<string, unknown>), blockHash: BLOCK_HASH_B };
    assert.throws(() => callLogsToExtract({ ...input, receipts: { [TX_A]: receipt } }), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when a receipt log names the same block number with another hash", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[0] = { ...receipt.logs[0]!, blockHash: BLOCK_HASH_B };
    assert.throws(() => callLogsToExtract(input), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when the block read for the time has another hash", () => {
    const input = pairedExtractInput({
      blocks: { "0xa": { timestamp: "0x64", hash: BLOCK_HASH_B } },
    });
    assert.throws(() => callLogsToExtract(input), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when a receipt log names another transaction", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[0] = { ...receipt.logs[0]!, transactionHash: TX_B };
    assert.throws(() => callLogsToExtract(input), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when the receipt copy of the Transfer has another amount", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[1] = { ...receipt.logs[1]!, data: encodeUint256(99n) };
    assert.throws(() => callLogsToExtract(input), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when the receipt copy of the Transfer has another address", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    receipt.logs[1] = { ...receipt.logs[1]!, address: OTHER_TOKEN };
    assert.throws(() => callLogsToExtract(input), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-log-mismatch when the receipt copy of the Transfer has another topic", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[] };
    const topics = [...receipt.logs[1]!.topics];
    topics[2] = padAddress(STRANGER);
    receipt.logs[1] = { ...receipt.logs[1]!, topics };
    assert.throws(() => callLogsToExtract(input), {
      message: `receipt-log-mismatch ${TX_A}`,
    });
  });

  it("names receipt-shape when a receipt has both a shape fault and a mismatch", () => {
    const input = pairedExtractInput();
    const receipt = input.receipts[TX_A] as { logs: ReceiptLog[]; blockHash: string };
    receipt.blockHash = BLOCK_HASH_B;
    const log = { ...receipt.logs[0]! };
    delete log.blockHash;
    receipt.logs[0] = log;
    assert.throws(() => callLogsToExtract(input), { message: `receipt-shape ${TX_A}` });
  });
});

describe("members left out without an error", () => {
  it("leaves the members out when topics[1] of the previous log has non-zero padding", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      topics: [AUTH_TOPIC, `0x${"11"}${"00".repeat(11)}${OTHER.slice(2)}`, NONCE_A],
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the previous log has two topics", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      topics: [AUTH_TOPIC, padAddress(OTHER)],
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the previous log has four topics", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      topics: [AUTH_TOPIC, padAddress(OTHER), NONCE_A, hex32(1)],
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the previous log has non-empty data", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      data: "0x00",
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the Transfer from word has non-zero padding", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
      topics: [TRANSFER_TOPIC0, `0x${"11"}${"00".repeat(11)}${OTHER.slice(2)}`, padAddress(ACCOUNT)],
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal(extract.settlements.length, 1);
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the Transfer has a fourth topic", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
      topics: [TRANSFER_TOPIC0, padAddress(OTHER), padAddress(ACCOUNT), hex32(1)],
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal(extract.settlements.length, 1);
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out when the Transfer data is 31 octets the decoder still reads", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
      data: `0x${"00".repeat(30)}01`,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal(extract.settlements[0]?.amount, "1");
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });

  it("leaves the members out for a Transfer from another address than the configured one", () => {
    const auth = authorizationUsedLog({
      authorizer: OTHER,
      nonce: NONCE_A,
      tx: TX_A,
      block: 10,
      logIndex: 4,
      address: OTHER_TOKEN,
    });
    const xfer = transferLog32({
      from: OTHER,
      to: ACCOUNT,
      amount: 1n,
      tx: TX_A,
      block: 10,
      logIndex: 5,
      address: OTHER_TOKEN,
    });
    const extract = callLogsToExtract(
      pairedExtractInput({
        logs: [xfer],
        receipts: { [TX_A]: receiptOf(TX_A, [auth, xfer]) },
      }),
    );
    assert.equal(extract.settlements.length, 1);
    assert.equal("authorizer" in extract.settlements[0]!, false);
  });
});

describe("signed extract members and audit", () => {
  it("verifies after JSON round-trip with both members inside", () => {
    const extract = callLogsToExtract(pairedExtractInput());
    const keys = generateExtractKeys();
    const signed = signRailExtract(extract, keys.privateKeyPem, keys.publicKeyPem);
    const back = JSON.parse(JSON.stringify(signed)) as typeof signed;
    assert.equal(back.body.settlements[0]?.authorizer, OTHER.toLowerCase());
    assert.equal(back.body.settlements[0]?.authorizationNonce, NONCE_A);
    assert.equal(verifyRailExtract(back, keys.publicKeyPem), true);
  });

  it("no longer verifies after authorizer is changed", () => {
    const extract = callLogsToExtract(pairedExtractInput());
    const keys = generateExtractKeys();
    const signed = signRailExtract(extract, keys.privateKeyPem, keys.publicKeyPem);
    const back = JSON.parse(JSON.stringify(signed)) as typeof signed;
    back.body.settlements[0]!.authorizer = STRANGER;
    assert.equal(verifyRailExtract(back, keys.publicKeyPem), false);
  });

  it("no longer verifies after authorizationNonce is changed", () => {
    const extract = callLogsToExtract(pairedExtractInput());
    const keys = generateExtractKeys();
    const signed = signRailExtract(extract, keys.privateKeyPem, keys.publicKeyPem);
    const back = JSON.parse(JSON.stringify(signed)) as typeof signed;
    back.body.settlements[0]!.authorizationNonce = NONCE_B;
    assert.equal(verifyRailExtract(back, keys.publicKeyPem), false);
  });

  it("still verifies a body that carries only authorizer", () => {
    const extract = callLogsToExtract(pairedExtractInput());
    const keys = generateExtractKeys();
    const row = { ...extract.settlements[0]! };
    delete row.authorizationNonce;
    const body = { ...extract, settlements: [row] };
    const signed = signRailExtract(body, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyRailExtract(signed, keys.publicKeyPem), true);
  });

  it("still verifies a body that carries only authorizationNonce", () => {
    const extract = callLogsToExtract(pairedExtractInput());
    const keys = generateExtractKeys();
    const row = { ...extract.settlements[0]! };
    delete row.authorizer;
    const body = { ...extract, settlements: [row] };
    const signed = signRailExtract(body, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyRailExtract(signed, keys.publicKeyPem), true);
  });

  it("gives the same audit findings and counts with both members, with neither, and with only one", () => {
    const extract = callLogsToExtract(pairedExtractInput());
    const keys = generateExtractKeys();
    const both = extract.settlements[0]!;
    const neither = { ...both };
    delete neither.authorizer;
    delete neither.authorizationNonce;
    const onlyOne = { ...both };
    delete onlyOne.authorizationNonce;
    const trust = {
      publicKeyPem: keys.publicKeyPem,
      accountId: extract.accountId,
      railId: extract.railId,
      windowStartMs: extract.windowStartMs,
      windowEndMs: extract.windowEndMs,
    };
    const reports = [both, neither, onlyOne].map((row) => {
      const signed = signRailExtract(
        { ...extract, settlements: [row] },
        keys.privateKeyPem,
        keys.publicKeyPem,
      );
      return audit({ receipts: [], checkpoints: [], extract: signed, trust });
    });
    assert.deepEqual(
      reports[0]!.findings.map((f) => f.code),
      reports[1]!.findings.map((f) => f.code),
    );
    assert.deepEqual(
      reports[0]!.findings.map((f) => f.code),
      reports[2]!.findings.map((f) => f.code),
    );
    assert.deepEqual(reports[0]!.counts, reports[1]!.counts);
    assert.deepEqual(reports[0]!.counts, reports[2]!.counts);
  });
});
