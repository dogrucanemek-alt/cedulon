import { createHash, createPublicKey, timingSafeEqual } from "node:crypto";
import { canonical } from "@cedulon/core";

/**
 * Offline OpenTimestamps check for a checkpoint.
 *
 * The proof commits with SHA-256 and, on the 2015 hello-world fixture, one
 * RIPEMD-160 step inside the Bitcoin script path. Verification never fetches
 * a header. The caller pins the 80-byte headers it is willing to trust.
 *
 * Bitcoin stores the merkle root in internal byte order at header bytes 36..68.
 * That field equals the attestation commitment directly. The byte-reversed
 * commitment is the merkle root block explorers print. The block hash is the
 * byte-reversed double-SHA-256 of the header, and it must sit under the
 * compact proof-of-work target in bytes 72..76. Without that check a caller
 * could pin a header that names any time. The target must also be no easier
 * than the Bitcoin mainnet minimum (nBits 0x1d00ffff), unless the caller sets
 * allowTestNetworkDifficulty.
 */

export const OTS_MAX_PROOF_BYTES = 65_536;
export const OTS_MAX_DEPTH = 256;
export const OTS_MAX_OPS = 4_096;
export const DEFAULT_TIME_ANCHOR_LAG_MS = 24 * 60 * 60 * 1000;
/** Bitcoin's consensus future-time limit: a header may be two hours ahead of the nodes. */
export const DEFAULT_BLOCK_TIME_TOLERANCE_MS = 2 * 60 * 60 * 1000;
const BITCOIN_MAINNET_MIN_BITS = 0x1d00ffff;

const MAX_MSG_BYTES = 4_096;
const MAX_ATTESTATION_PAYLOAD = 8_192;
const MAX_URI_BYTES = 1_000;
const HEADER_BYTES = 80;

const MAGIC = Buffer.from(
  "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294",
  "hex",
);
/** Magic, version, file-hash op, and the 32-byte file digest. No timestamp bytes. */
export const OTS_FILE_DIGEST_PREFIX = MAGIC.length + 2 + 32;
const BITCOIN_TAG = Buffer.from("0588960d73d71901", "hex");
const PENDING_TAG = Buffer.from("83dfe30d2ef90c8e", "hex");
const URI_CHARS = /^[A-Za-z0-9\-._/:]*$/;

export type TimeAnchorNotice = {
  code: string;
  detail: string;
  severity: "fail" | "warn";
};

export type PinnedBitcoinHeaders = Readonly<Record<number, string>>;

export type TimeAnchorResult = {
  status: "anchored" | "pending" | "failure";
  code?: string;
  severity?: "fail" | "warn";
  detail?: string;
  height?: number;
  /** Unix seconds from header bytes 68..72, little-endian. */
  blockHeaderTime?: number;
  /** Lowercase hex of the byte-reversed double-SHA-256 of the header. */
  blockHash?: string;
  findings: TimeAnchorNotice[];
  warnings: TimeAnchorNotice[];
};

export type VerifyCheckpointTimeAnchorInput = {
  checkpointCoseBytes?: Uint8Array;
  otsProofBytes?: Uint8Array;
  pinnedBitcoinHeaders?: PinnedBitcoinHeaders;
  /** Checkpoint window end, in milliseconds. Compared with the header time. */
  endMs?: number;
  /** How long after endMs a block may be before the anchor is late. Default 24h. */
  maxLagMs?: number;
  /**
   * How far before endMs a header time may sit and still anchor.
   * Default 7_200_000 (2 hours). A non-negative safe integer.
   */
  blockTimeToleranceMs?: number;
  /**
   * Permit a pinned header whose target is easier than mainnet nBits 0x1d00ffff.
   * The result then carries the warning time-anchor-test-network.
   */
  allowTestNetworkDifficulty?: boolean;
};

type Collected =
  | { kind: "bitcoin"; height: number; commitment: Buffer }
  | { kind: "pending"; uri: string }
  | { kind: "unknown"; tag: string };

class OtsRefuse extends Error {
  readonly code: string;
  constructor(code: string, detail: string) {
    super(detail);
    this.name = "OtsRefuse";
    this.code = code;
  }
}

function refuse(code: string, detail: string): never {
  throw new OtsRefuse(code, detail);
}

function notice(code: string, detail: string, severity: "fail" | "warn"): TimeAnchorNotice {
  return { code, detail, severity };
}

function failure(
  code: string,
  detail: string,
  extra: Partial<TimeAnchorResult> = {},
): TimeAnchorResult {
  return {
    status: "failure",
    code,
    severity: "fail",
    detail,
    findings: [notice(code, detail, "fail")],
    warnings: [],
    ...extra,
  };
}

function warning(
  code: string,
  detail: string,
  extra: Partial<TimeAnchorResult> = {},
): TimeAnchorResult {
  return {
    status: "failure",
    code,
    severity: "warn",
    detail,
    findings: [],
    warnings: [notice(code, detail, "warn")],
    ...extra,
  };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

class Cursor {
  pos = 0;
  ops = 0;
  constructor(readonly buf: Buffer) {}

  remaining(): number {
    return this.buf.length - this.pos;
  }

  readByte(): number {
    if (this.pos >= this.buf.length) refuse("time-anchor-truncated", "OpenTimestamps proof ended early");
    const b = this.buf[this.pos];
    this.pos += 1;
    return b ?? 0;
  }

  readBytes(n: number): Buffer {
    if (n < 0 || this.pos + n > this.buf.length) {
      refuse("time-anchor-truncated", "OpenTimestamps proof ended early");
    }
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return Buffer.from(out);
  }

  readVaruint(): number {
    let value = 0n;
    let shift = 0n;
    for (let i = 0; i < 9; i += 1) {
      const b = this.readByte();
      value |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) {
        if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
          refuse("time-anchor-malformed", "OpenTimestamps varint does not fit a safe integer");
        }
        return Number(value);
      }
      shift += 7n;
    }
    refuse("time-anchor-malformed", "OpenTimestamps varint is longer than 9 bytes");
  }

  readBounded(max: number, what: string): Buffer {
    const n = this.readVaruint();
    if (this.pos + n > this.buf.length) {
      refuse("time-anchor-truncated", "OpenTimestamps proof ended early");
    }
    if (n > max) {
      refuse(
        what === "attestation" ? "time-anchor-malformed" : "time-anchor-msg-too-long",
        what === "attestation"
          ? `attestation payload is ${n} bytes, above ${max}`
          : `operation argument is ${n} bytes, above ${max}`,
      );
    }
    return this.readBytes(n);
  }
}

function readVaruintFrom(bytes: Buffer, offset: number): { value: bigint; offset: number } {
  let value = 0n;
  let shift = 0n;
  for (let i = 0; i < 9; i += 1) {
    if (offset >= bytes.length) refuse("time-anchor-truncated", "OpenTimestamps proof ended early");
    const b = bytes[offset] ?? 0;
    offset += 1;
    value |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value, offset };
    shift += 7n;
  }
  refuse("time-anchor-malformed", "OpenTimestamps varint is longer than 9 bytes");
}

function applyOp(cur: Cursor, tag: number, msg: Buffer): Buffer {
  if (tag === 0x08) return createHash("sha256").update(msg).digest();
  if (tag === 0x03) return createHash("ripemd160").update(msg).digest();
  if (tag !== 0xf0 && tag !== 0xf1) {
    refuse("time-anchor-unknown-op", `OpenTimestamps operation 0x${tag.toString(16)} is not accepted`);
  }
  const arg = cur.readBounded(MAX_MSG_BYTES, "argument");
  if (arg.length === 0) refuse("time-anchor-malformed", "append and prepend arguments must not be empty");
  const nextLen = msg.length + arg.length;
  if (nextLen > MAX_MSG_BYTES) {
    refuse("time-anchor-msg-too-long", `operation result is ${nextLen} bytes, above ${MAX_MSG_BYTES}`);
  }
  return tag === 0xf0 ? Buffer.concat([msg, arg]) : Buffer.concat([arg, msg]);
}

function parseAttestation(cur: Cursor, commitment: Buffer): Collected {
  const tag = cur.readBytes(8);
  const payload = cur.readBounded(MAX_ATTESTATION_PAYLOAD, "attestation");
  if (tag.equals(BITCOIN_TAG)) {
    const height = readVaruintFrom(payload, 0);
    if (height.offset !== payload.length) {
      refuse("time-anchor-malformed", "Bitcoin attestation payload is not a single height");
    }
    if (height.value > 0xffffffffn) {
      refuse("time-anchor-malformed", "Bitcoin attestation height does not fit in 32 bits");
    }
    return { kind: "bitcoin", height: Number(height.value), commitment };
  }
  if (tag.equals(PENDING_TAG)) {
    const len = readVaruintFrom(payload, 0);
    if (len.value > BigInt(MAX_URI_BYTES)) {
      refuse("time-anchor-malformed", "calendar URI is longer than 1000 bytes");
    }
    const start = len.offset;
    const end = start + Number(len.value);
    if (end !== payload.length) {
      refuse("time-anchor-malformed", "pending attestation payload is not a single URI");
    }
    const uri = payload.subarray(start, end).toString("utf8");
    if (!URI_CHARS.test(uri)) {
      refuse("time-anchor-malformed", "calendar URI contains a character OpenTimestamps does not allow");
    }
    return { kind: "pending", uri };
  }
  return { kind: "unknown", tag: tag.toString("hex") };
}

function parseOne(cur: Cursor, tag: number, msg: Buffer, depth: number): Collected[] {
  if (tag === 0x00) return [parseAttestation(cur, msg)];
  cur.ops += 1;
  if (cur.ops > OTS_MAX_OPS) {
    refuse("time-anchor-too-many-ops", `OpenTimestamps proof has more than ${OTS_MAX_OPS} operations`);
  }
  const next = applyOp(cur, tag, msg);
  return parseTimestamp(cur, next, depth + 1);
}

function parseTimestamp(cur: Cursor, msg: Buffer, depth: number): Collected[] {
  if (depth > OTS_MAX_DEPTH) {
    refuse("time-anchor-too-deep", `OpenTimestamps proof is nested more than ${OTS_MAX_DEPTH} levels`);
  }
  const out: Collected[] = [];
  let tag = cur.readByte();
  while (tag === 0xff) {
    out.push(...parseOne(cur, cur.readByte(), msg, depth));
    tag = cur.readByte();
  }
  out.push(...parseOne(cur, tag, msg, depth));
  return out;
}

type ParsedProof = { fileDigest: Buffer; attestations: Collected[] };

function parseProof(bytes: Buffer): ParsedProof {
  if (bytes.length > OTS_MAX_PROOF_BYTES) {
    refuse("time-anchor-proof-too-large", `OpenTimestamps proof is ${bytes.length} bytes, above ${OTS_MAX_PROOF_BYTES}`);
  }
  if (bytes.length < MAGIC.length) {
    refuse("time-anchor-truncated", "OpenTimestamps proof ended early");
  }
  if (!bytes.subarray(0, MAGIC.length).equals(MAGIC)) {
    refuse("time-anchor-bad-magic", "OpenTimestamps proof magic does not match");
  }
  const cur = new Cursor(bytes);
  cur.pos = MAGIC.length;
  const version = cur.readByte();
  if (version !== 1) {
    refuse("time-anchor-bad-version", `OpenTimestamps proof version ${version} is not supported`);
  }
  const fileOp = cur.readByte();
  if (fileOp !== 0x08) {
    refuse("time-anchor-file-hash-op", "OpenTimestamps file-hash operation must be SHA-256");
  }
  const fileDigest = cur.readBytes(32);
  const attestations = parseTimestamp(cur, fileDigest, 1);
  if (cur.pos !== bytes.length) {
    refuse("time-anchor-trailing-bytes", "OpenTimestamps proof has bytes after the timestamp");
  }
  return { fileDigest, attestations };
}

function decodeHeader(hex: unknown): Buffer | TimeAnchorResult {
  if (typeof hex !== "string") {
    return failure("time-anchor-header-malformed", "pinned Bitcoin header must be 80 bytes of hex");
  }
  const text = hex.trim();
  if (!/^[0-9a-fA-F]{160}$/.test(text)) {
    return failure("time-anchor-header-malformed", "pinned Bitcoin header must be 80 bytes of hex");
  }
  const header = Buffer.from(text, "hex");
  if (header.length !== HEADER_BYTES) {
    return failure("time-anchor-header-malformed", "pinned Bitcoin header must be 80 bytes");
  }
  return header;
}

function compactTarget(bits: number): { target: bigint; invalid: boolean } {
  const size = bits >>> 24;
  const word = bits & 0x007fffff;
  const negative = word !== 0 && (bits & 0x00800000) !== 0;
  const overflow = word !== 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
  const target =
    size <= 3 ? BigInt(word >>> (8 * (3 - size))) : BigInt(word) << (8n * BigInt(size - 3));
  return { target, invalid: negative || overflow || target === 0n };
}

const MAINNET_MIN_TARGET = compactTarget(BITCOIN_MAINNET_MIN_BITS).target;

function proofOfWork(header: Buffer): { ok: boolean; blockHash: string } {
  const decoded = compactTarget(header.readUInt32LE(72));
  const internal = createHash("sha256").update(createHash("sha256").update(header).digest()).digest();
  const blockHash = Buffer.from(internal).reverse().toString("hex");
  if (decoded.invalid) return { ok: false, blockHash };
  return { ok: BigInt(`0x${blockHash}`) <= decoded.target, blockHash };
}

function easierThanMainnet(header: Buffer): boolean {
  const decoded = compactTarget(header.readUInt32LE(72));
  if (decoded.invalid) return false;
  return decoded.target > MAINNET_MIN_TARGET;
}

function lookupHeader(headers: PinnedBitcoinHeaders | undefined, height: number): unknown {
  if (!headers) return undefined;
  const record = headers as Readonly<Record<string, unknown>>;
  return record[height] ?? record[String(height)];
}

function timeOnHeader(
  height: number,
  header: Buffer,
  blockHash: string,
  endMs: number | undefined,
  maxLagMs: number | undefined,
  blockTimeToleranceMs: number | undefined,
  endLabel: string,
): TimeAnchorResult {
  const blockHeaderTime = header.readUInt32LE(68);
  const where = { height, blockHeaderTime, blockHash };
  if (endMs === undefined || !Number.isSafeInteger(endMs)) {
    return failure("time-anchor-bad-window", "endMs must be a safe integer millisecond timestamp", where);
  }
  const lag = maxLagMs === undefined ? DEFAULT_TIME_ANCHOR_LAG_MS : maxLagMs;
  if (!Number.isSafeInteger(lag) || lag < 0 || endMs > Number.MAX_SAFE_INTEGER - lag) {
    return failure("time-anchor-bad-window", "maxLagMs must be a non-negative safe integer", where);
  }
  const tolerance =
    blockTimeToleranceMs === undefined ? DEFAULT_BLOCK_TIME_TOLERANCE_MS : blockTimeToleranceMs;
  if (!Number.isSafeInteger(tolerance) || tolerance < 0) {
    return failure(
      "time-anchor-bad-window",
      "blockTimeToleranceMs must be a non-negative safe integer",
      where,
    );
  }
  const blockTimeMs = blockHeaderTime * 1000;
  if (blockTimeMs < endMs - tolerance) {
    const detail = `Bitcoin block ${height} time ${blockHeaderTime} is earlier than ${endLabel} ${endMs} by more than the ${tolerance} ms block-time tolerance`;
    return failure("time-anchor-before-window-end", detail, where);
  }
  if (blockTimeMs < endMs) {
    const detail = `Bitcoin block ${height} time ${blockHeaderTime} is earlier than ${endLabel} ${endMs}, inside the ${tolerance} ms block-time tolerance`;
    return {
      status: "anchored",
      height,
      blockHeaderTime,
      blockHash,
      findings: [],
      warnings: [notice("time-anchor-block-time-skew", detail, "warn")],
    };
  }
  if (blockTimeMs > endMs + lag) {
    const detail = `Bitcoin block ${height} time ${blockHeaderTime} is later than ${endLabel} ${endMs} by more than ${lag} ms`;
    return {
      status: "anchored",
      height,
      blockHeaderTime,
      blockHash,
      findings: [],
      warnings: [notice("time-anchor-late", detail, "warn")],
    };
  }
  return {
    status: "anchored",
    height,
    blockHeaderTime,
    blockHash,
    findings: [],
    warnings: [],
  };
}

function withTestNetwork(result: TimeAnchorResult, height: number): TimeAnchorResult {
  return {
    ...result,
    warnings: [
      ...result.warnings,
      notice(
        "time-anchor-test-network",
        `pinned header at height ${height} has a target easier than the Bitcoin mainnet minimum nBits 0x1d00ffff; the caller set allowTestNetworkDifficulty`,
        "warn",
      ),
    ],
  };
}

function verifyBitcoin(
  att: { height: number; commitment: Buffer },
  headers: PinnedBitcoinHeaders | undefined,
  endMs: number | undefined,
  maxLagMs: number | undefined,
  blockTimeToleranceMs: number | undefined,
  allowTestNetworkDifficulty: boolean | undefined,
  endLabel: string,
): TimeAnchorResult {
  const hex = lookupHeader(headers, att.height);
  if (hex === undefined) {
    return warning(
      "time-anchor-header-unpinned",
      `Bitcoin attestation names block ${att.height}, which is not in the pinned header set`,
      { height: att.height },
    );
  }
  const decoded = decodeHeader(hex);
  if (!Buffer.isBuffer(decoded)) return decoded;
  const header = decoded;
  // Internal byte order. Reversing here would reject block 358391.
  if (!att.commitment.equals(header.subarray(36, 68))) {
    return failure(
      "time-anchor-merkle-mismatch",
      `Bitcoin attestation at height ${att.height} does not commit to the pinned header's merkle root`,
      { height: att.height },
    );
  }
  const pow = proofOfWork(header);
  if (!pow.ok) {
    return failure(
      "time-anchor-block-hash-mismatch",
      `pinned header at height ${att.height} has double-SHA-256 ${pow.blockHash}, which does not meet its proof-of-work target`,
      { height: att.height, blockHash: pow.blockHash },
    );
  }
  const easy = easierThanMainnet(header);
  if (easy && allowTestNetworkDifficulty !== true) {
    return failure(
      "time-anchor-header-difficulty",
      `pinned header at height ${att.height} has a target easier than the Bitcoin mainnet minimum nBits 0x1d00ffff`,
      { height: att.height, blockHash: pow.blockHash },
    );
  }
  const timed = timeOnHeader(
    att.height,
    header,
    pow.blockHash,
    endMs,
    maxLagMs,
    blockTimeToleranceMs,
    endLabel,
  );
  return easy ? withTestNetwork(timed, att.height) : timed;
}

function cryptoVerified(result: TimeAnchorResult): boolean {
  return result.status === "anchored" || result.code === "time-anchor-before-window-end";
}

function earliestHeader(pool: TimeAnchorResult[]): TimeAnchorResult {
  return pool.reduce((best, item) =>
    (item.blockHeaderTime ?? Number.MAX_SAFE_INTEGER) < (best.blockHeaderTime ?? Number.MAX_SAFE_INTEGER)
      ? item
      : best,
  );
}

function chooseBitcoin(results: TimeAnchorResult[]): TimeAnchorResult {
  const verified = results.filter(cryptoVerified);
  const tooEarly = verified.filter((r) => r.code === "time-anchor-before-window-end");
  if (tooEarly.length > 0) return earliestHeader(tooEarly);
  if (verified.length > 0) {
    const clean = verified.filter((r) => r.status === "anchored" && r.warnings.length === 0);
    const late = verified.filter((r) => r.status === "anchored");
    const pool = clean.length > 0 ? clean : late.length > 0 ? late : verified;
    return earliestHeader(pool);
  }
  return results.find((r) => r.code !== "time-anchor-header-unpinned") ?? results[0]!;
}

/**
 * The file digest in an OpenTimestamps header.
 *
 * The size bound is the proof's byte length, which may be longer than the
 * buffer when the caller has decoded only the prefix. A proof over the bound
 * is refused before this function reads the header. The 32-byte digest is
 * copied; the proof itself is not.
 */
export function readOtsFileDigest(
  proof: Uint8Array,
  byteLength = proof.length,
): { ok: true; digest: Uint8Array } | { ok: false; result: TimeAnchorResult } {
  if (byteLength > OTS_MAX_PROOF_BYTES) {
    return {
      ok: false,
      result: failure(
        "time-anchor-proof-too-large",
        `OpenTimestamps proof is ${byteLength} bytes, above ${OTS_MAX_PROOF_BYTES}`,
      ),
    };
  }
  const short = (n: number): boolean => byteLength < n || proof.length < n;
  if (short(MAGIC.length)) {
    return { ok: false, result: failure("time-anchor-truncated", "OpenTimestamps proof ended early") };
  }
  for (let i = 0; i < MAGIC.length; i += 1) {
    if ((proof[i] ?? 0) !== (MAGIC[i] ?? 0)) {
      return { ok: false, result: failure("time-anchor-bad-magic", "OpenTimestamps proof magic does not match") };
    }
  }
  if (short(MAGIC.length + 1)) {
    return { ok: false, result: failure("time-anchor-truncated", "OpenTimestamps proof ended early") };
  }
  const version = proof[MAGIC.length] ?? 0;
  if (version !== 1) {
    return {
      ok: false,
      result: failure("time-anchor-bad-version", `OpenTimestamps proof version ${version} is not supported`),
    };
  }
  if (short(MAGIC.length + 2)) {
    return { ok: false, result: failure("time-anchor-truncated", "OpenTimestamps proof ended early") };
  }
  const fileOp = proof[MAGIC.length + 1] ?? 0;
  if (fileOp !== 0x08) {
    return {
      ok: false,
      result: failure("time-anchor-file-hash-op", "OpenTimestamps file-hash operation must be SHA-256"),
    };
  }
  const at = MAGIC.length + 2;
  if (short(at + 32)) {
    return { ok: false, result: failure("time-anchor-truncated", "OpenTimestamps proof ended early") };
  }
  return { ok: true, digest: proof.slice(at, at + 32) };
}

type BitcoinAnchorOptions = {
  endMs: number | undefined;
  pinnedBitcoinHeaders?: PinnedBitcoinHeaders;
  maxLagMs?: number;
  blockTimeToleranceMs?: number;
  allowTestNetworkDifficulty?: boolean;
};

type ParsedAnchorOptions = {
  mismatchDetail: string;
  absentDetail: string;
  /** Phrase the time rule uses for the window end. Checkpoints say "checkpoint end". */
  endLabel: string;
  /**
   * Read only after the digest matches and only when the proof carries a
   * Bitcoin attestation. A digest mismatch must not touch these fields.
   */
  readBitcoin: () => BitcoinAnchorOptions;
};

function attestParsedProof(
  parsed: ParsedProof,
  subject: Uint8Array | undefined,
  options: ParsedAnchorOptions,
): TimeAnchorResult {
  if (!(subject instanceof Uint8Array)) {
    return failure("time-anchor-digest-mismatch", options.absentDetail);
  }
  const got = createHash("sha256").update(subject).digest();
  if (!sameBytes(got, parsed.fileDigest)) {
    return failure("time-anchor-digest-mismatch", options.mismatchDetail);
  }
  const bitcoin = parsed.attestations.filter((a): a is Extract<Collected, { kind: "bitcoin" }> => a.kind === "bitcoin");
  if (bitcoin.length === 0) {
    const pending = parsed.attestations.filter((a) => a.kind === "pending");
    if (pending.length > 0) {
      return {
        status: "pending",
        code: "time-anchor-pending",
        severity: "warn",
        detail: "OpenTimestamps proof has only calendar attestations, so Bitcoin has not confirmed it",
        findings: [],
        warnings: [
          notice(
            "time-anchor-pending",
            "OpenTimestamps proof has only calendar attestations, so Bitcoin has not confirmed it",
            "warn",
          ),
        ],
      };
    }
    const unknown = parsed.attestations.find((a) => a.kind === "unknown");
    if (unknown && unknown.kind === "unknown") {
      return failure(
        "time-anchor-unknown-attestation",
        `OpenTimestamps proof attestation ${unknown.tag} is not a Bitcoin or calendar attestation`,
      );
    }
    return failure("time-anchor-malformed", "OpenTimestamps proof carries no attestation");
  }
  const bitcoinOptions = options.readBitcoin();
  return chooseBitcoin(
    bitcoin.map((att) =>
      verifyBitcoin(
        att,
        bitcoinOptions.pinnedBitcoinHeaders,
        bitcoinOptions.endMs,
        bitcoinOptions.maxLagMs,
        bitcoinOptions.blockTimeToleranceMs,
        bitcoinOptions.allowTestNetworkDifficulty,
        options.endLabel,
      ),
    ),
  );
}

export function verifyCheckpointTimeAnchor(input: VerifyCheckpointTimeAnchorInput): TimeAnchorResult {
  const proof = input.otsProofBytes;
  if (!(proof instanceof Uint8Array) || proof.length === 0) {
    const detail = "no OpenTimestamps proof was supplied";
    return warning("time-anchor-missing", detail);
  }
  // The caller's bytes are still the original view. Refuse on that length
  // before Buffer.from, or any other copy, allocates a second one.
  if (proof.length > OTS_MAX_PROOF_BYTES) {
    return failure(
      "time-anchor-proof-too-large",
      `OpenTimestamps proof is ${proof.length} bytes, above ${OTS_MAX_PROOF_BYTES}`,
    );
  }
  try {
    const parsed = parseProof(Buffer.from(proof));
    return attestParsedProof(parsed, input.checkpointCoseBytes, {
      mismatchDetail: "OpenTimestamps file digest does not equal SHA-256 of the checkpoint COSE_Sign1 bytes",
      absentDetail: "no checkpoint bytes were supplied to compare with the proof digest",
      endLabel: "checkpoint end",
      readBitcoin: () => ({
        endMs: input.endMs,
        pinnedBitcoinHeaders: input.pinnedBitcoinHeaders,
        maxLagMs: input.maxLagMs,
        blockTimeToleranceMs: input.blockTimeToleranceMs,
        allowTestNetworkDifficulty: input.allowTestNetworkDifficulty,
      }),
    });
  } catch (err) {
    if (err instanceof OtsRefuse) return failure(err.code, err.message);
    throw err;
  }
}

/**
 * A presented extract: the scoped body, the signature beside it, and the
 * carried public key. The anchor decodes the signature with the rail
 * verifier's base64 rule and re-encodes it as standard padded base64.
 */
export type ExtractAnchorSource = {
  body?: unknown;
  signature?: unknown;
  publicKeyPem?: unknown;
};

export type VerifyExtractTimeAnchorOptions = {
  pinnedBitcoinHeaders?: PinnedBitcoinHeaders;
  maxLagMs?: number;
  blockTimeToleranceMs?: number;
  allowTestNetworkDifficulty?: boolean;
};

const IJSON_REFUSED = Symbol("ijson-refused");

function hasInheritedEnumerable(value: object): boolean {
  for (const key in value) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) return true;
  }
  return false;
}

/** RFC 7493 §2.1: no surrogates and no noncharacters, in names or in string values. */
function ijsonTextOk(text: string): boolean {
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xd800 && cp <= 0xdfff) return false;
    if (cp >= 0xfdd0 && cp <= 0xfdef) return false;
    if ((cp & 0xffff) >= 0xfffe) return false;
  }
  return true;
}

/** A plain copy, or IJSON_REFUSED when the value is not I-JSON. */
function ijsonCopy(value: unknown): unknown {
  if (value === null) return null;
  if (typeof value === "string") return ijsonTextOk(value) ? value : IJSON_REFUSED;
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : IJSON_REFUSED;
  if (typeof value !== "object") return IJSON_REFUSED;
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) return IJSON_REFUSED;
    if (hasInheritedEnumerable(value) || Object.getOwnPropertySymbols(value).length > 0) return IJSON_REFUSED;
    if (Object.keys(value).length !== value.length) return IJSON_REFUSED;
    for (const name of Object.getOwnPropertyNames(value)) {
      if (name === "length") continue;
      const desc = Object.getOwnPropertyDescriptor(value, name);
      if (!desc?.enumerable) return IJSON_REFUSED;
    }
    const copy: unknown[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const item = ijsonCopy(value[i]);
      if (item === IJSON_REFUSED) return IJSON_REFUSED;
      copy.push(item);
    }
    return copy;
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return IJSON_REFUSED;
  if (hasInheritedEnumerable(value) || Object.getOwnPropertySymbols(value).length > 0) return IJSON_REFUSED;
  for (const name of Object.getOwnPropertyNames(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, name);
    if (!desc?.enumerable) return IJSON_REFUSED;
  }
  const copy: Record<string, unknown> = Object.create(null);
  for (const name of Object.keys(value)) {
    if (!ijsonTextOk(name)) return IJSON_REFUSED;
    const item = ijsonCopy((value as Record<string, unknown>)[name]);
    if (item === IJSON_REFUSED) return IJSON_REFUSED;
    copy[name] = item;
  }
  return copy;
}

const PEM_BLOCK = /-----BEGIN ([A-Za-z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;

/**
 * SubjectPublicKeyInfo only. The PEM label must be exactly `PUBLIC KEY`.
 * Text outside the armour is not a label. Bare base64 is SPKI DER.
 * `BEGIN` inside that base64 is not a label.
 */
function spkiDerForAnchor(key: string): Buffer | null {
  let der: Buffer;
  if (key.includes("-----")) {
    const blocks: { label: string; body: string }[] = [];
    for (const match of key.matchAll(PEM_BLOCK)) {
      blocks.push({ label: match[1] ?? "", body: match[2] ?? "" });
    }
    if (blocks.length !== 1 || blocks[0]!.label !== "PUBLIC KEY") return null;
    const body = blocks[0]!.body.replace(/\s+/g, "");
    if (body.length === 0 || body.length % 4 === 1) return null;
    der = Buffer.from(body, "base64");
    if (der.length === 0) return null;
  } else {
    const body = key.replace(/\s+/g, "");
    if (body.length === 0 || body.length % 4 === 1) return null;
    der = Buffer.from(body, "base64");
    if (der.length === 0) return null;
  }
  try {
    const exported = createPublicKey({ key: der, format: "der", type: "spki" }).export({
      type: "spki",
      format: "der",
    });
    return Buffer.isBuffer(exported) ? exported : Buffer.from(exported);
  } catch {
    return null;
  }
}

type PreparedExtract = { octets: Uint8Array; windowEndMs: number | undefined };

/**
 * The body that is hashed, and the window end read from that copy.
 * Null when the extract is not three I-JSON values the anchor can name.
 * A throw while reading the extract is a refusal, not a TypeError for the caller.
 */
export function anchoredExtractPrepared(extract: unknown): PreparedExtract | null {
  return prepareAnchoredExtract(extract);
}

function prepareAnchoredExtract(extract: unknown): PreparedExtract | null {
  try {
    if (extract === null || typeof extract !== "object") return null;
    const source = extract as ExtractAnchorSource;
    if (typeof source.signature !== "string" || typeof source.publicKeyPem !== "string") return null;
    const der = spkiDerForAnchor(source.publicKeyPem);
    if (der === null) return null;
    const body = ijsonCopy(source.body);
    if (body === IJSON_REFUSED) return null;
    const signature = Buffer.from(source.signature, "base64").toString("base64");
    const text = canonical({ body, signature, spki: der.toString("base64") });
    let windowEndMs: number | undefined;
    if (body !== null && typeof body === "object" && !Array.isArray(body)) {
      const end = (body as Record<string, unknown>).windowEndMs;
      if (typeof end === "number") windowEndMs = end;
    }
    return { octets: Buffer.from(text, "utf8"), windowEndMs };
  } catch {
    return null;
  }
}

/**
 * UTF-8 of the RFC 8785 encoding of `{ body, signature, spki }`.
 *
 * `body` is an I-JSON copy of the scoped body. `signature` is that signature
 * decoded with the rail verifier's base64 rule and re-encoded as standard
 * padded base64, so padded base64 and unpadded base64url are one anchor.
 * `spki` is the base64 of the carried SubjectPublicKeyInfo DER. A private-key
 * PEM is refused. Null when those three cannot be formed. The OpenTimestamps
 * proof commits to SHA-256 of these octets, not to the body alone.
 */
export function anchoredExtractOctets(extract: ExtractAnchorSource | null): Uint8Array | null {
  return prepareAnchoredExtract(extract)?.octets ?? null;
}

/**
 * The checkpoint check, over the anchored extract octets.
 *
 * The window end is the extract's signed `windowEndMs`. Parsing, the pinned
 * header check, and the result codes are the ones `verifyCheckpointTimeAnchor`
 * uses. The size bound runs on the caller's proof length before those bytes
 * are copied.
 */
export function verifyExtractTimeAnchor(
  extract: ExtractAnchorSource | null,
  otsProofBytes?: Uint8Array,
  options: VerifyExtractTimeAnchorOptions | null = {},
): TimeAnchorResult {
  return verifyAnchoredExtractTimeAnchor(prepareAnchoredExtract(extract), otsProofBytes, options);
}

/**
 * The same check as `verifyExtractTimeAnchor`, over octets and a window end
 * already taken from one read of the extract.
 */
export function verifyAnchoredExtractTimeAnchor(
  prepared: PreparedExtract | null,
  otsProofBytes?: Uint8Array,
  options: VerifyExtractTimeAnchorOptions | null = {},
): TimeAnchorResult {
  const proof = otsProofBytes;
  if (!(proof instanceof Uint8Array) || proof.length === 0) {
    return warning("time-anchor-missing", "no OpenTimestamps proof was supplied");
  }
  if (proof.length > OTS_MAX_PROOF_BYTES) {
    return failure(
      "time-anchor-proof-too-large",
      `OpenTimestamps proof is ${proof.length} bytes, above ${OTS_MAX_PROOF_BYTES}`,
    );
  }
  try {
    const parsed = parseProof(Buffer.from(proof));
    return attestParsedProof(parsed, prepared?.octets, {
      mismatchDetail: "OpenTimestamps file digest does not equal SHA-256 of the anchored extract octets",
      absentDetail:
        "anchored extract octets could not be formed from the presented body, signature and carried key",
      endLabel: "extract window end",
      readBitcoin: () => {
        const opts = options !== null && typeof options === "object" ? options : {};
        return {
          endMs: prepared?.windowEndMs,
          pinnedBitcoinHeaders: opts.pinnedBitcoinHeaders,
          maxLagMs: opts.maxLagMs,
          blockTimeToleranceMs: opts.blockTimeToleranceMs,
          allowTestNetworkDifficulty: opts.allowTestNetworkDifficulty,
        };
      },
    });
  } catch (err) {
    if (err instanceof OtsRefuse) return failure(err.code, err.message);
    return failure("time-anchor-malformed", "extract time-anchor options could not be read");
  }
}
