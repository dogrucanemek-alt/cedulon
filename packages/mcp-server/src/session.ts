import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative } from "node:path";
import {
  AUDIT_MAX_CHECKPOINTS,
  AUDIT_MAX_RECEIPTS,
  audit,
  auditHybrid,
  type AuditCounts,
  type Finding,
  type HybridRecordsAuditInput,
  type IssuerTrustPin,
  type PayeeTrustPins,
  type RailTrustPin,
} from "@cedulon/audit";
import {
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
  type HybridCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  PolicyEngine,
  canonical,
  hashClaimRefusal,
  isValidAmountText,
  parseIJson,
  policyDocument,
  type Policy,
} from "@cedulon/core";
import type { SignedManifest } from "@cedulon/manifest";
import { claimsFromCbor, generateReceiptKeys, isValidNonce, receiptHash, signHybridReceipt, signReceipt, verifyCounterSignature, verifyReceipt, type HybridReceipt, type SignedReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import {
  createHybridPolicy,
  decodeCoseSign1,
  ensureSignProbe,
  hexToBytes,
  isPinnedPolicy,
  kidFromPublicKeyPem,
  namedDecodeRefusal,
  pemPqSigner,
  pemSigner,
  sameSpkiKey,
  type HybridPolicy,
  type HybridPolicyConfig,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import {
  RailLedger,
  gatedSettleWithLedger,
  verifyHybridRailExtract,
  verifyRailExtract,
  type AdapterKeys,
  type RailSettlement,
  type SignedRailExtract,
} from "@cedulon/x402-adapter";
import {
  foldJournal,
  type ExternalRail,
  type FoldedIntent,
  type JournalEntry,
} from "./journal.ts";
import { protectPrivatePem, unprotectPrivatePem, unprotectPrivatePemDetailed } from "./dpapi.ts";

export type { ExternalRail, ExternalSubmitRow, JournalEntry, JournalPhase, FoldedIntent } from "./journal.ts";
export { foldJournal, MockExternalRail } from "./journal.ts";

export type SubmitExternalOpts = {
  nowMs?: number;
  /** Test-only: throw after this phase is durable. */
  crashAfter?: "prepared" | "submitted";
  /**
   * Test-only. The save that would make this phase durable throws before the
   * file changes. Read once, and only for this call. Absent, every save is
   * unchanged. A host that holds the session has no method that arms a later
   * write.
   */
  failNextStateWrite?: "submitted" | "accepted" | "settled";
};

export type IndeterminateEvidence = {
  extract: SignedRailExtract;
  railKeyPem: string;
};

export type ResolveIndeterminateOutcome =
  | { ok: true; receipt: SignedReceipt }
  | { ok: true; released: true }
  | { ok: false; reason: string };

// Read from package.json rather than restating it: the version reaches clients
// through `initialize` and through `cedulon_status`, and a second hand-written
// copy drifts the moment a release bumps only one of them.
export const MCP_SERVER_VERSION: string = createRequire(import.meta.url)("../package.json").version;

export type SpendArgs = {
  amount: string;
  currency: string;
  payee: string;
  nonce: string;
  tool?: string;
};

export type SpendOk = { ok: true; receipt: SignedReceipt };
export type SpendDeny = { ok: false; reason: string };
export type SpendOutcome = SpendOk | SpendDeny;

export type AuditArgs = {
  /**
   * A rail extract the caller was presented with. Present, it is the
   * settlement side of the audit and the in-process ledger is not consulted:
   * the rail operator's signed document has standing this server's own
   * simulation of a rail does not, and the two cannot both be the population.
   */
  extract?: SignedRailExtract;
  extraSettlements?: RailSettlement[];
  /**
   * Trust roots the caller holds out of band. Without them the audit is checking
   * this server's records against this server's own key, which is a question
   * that answers itself - so every answer it could give was conditional.
   */
  trust?: RailTrustPin;
  issuerTrust?: IssuerTrustPin;
  witnessTrust?: IssuerTrustPin;
  payeeTrust?: PayeeTrustPins;
  manifest?: SignedManifest;
  manifestTrust?: IssuerTrustPin;
};

/**
 * A session that signs and audits both halves. The pairs are the caller's
 * pins. They are not read out of a signed record. `rail` verifies a presented
 * rail extract. `manifest` verifies a presented manifest.
 */
export type SessionHybridProfile = {
  receiptPqSigner: PqSigner;
  checkpointPqSigner: PqSigner;
  policy: HybridPolicyConfig;
  rail: HybridPolicy;
  manifest: HybridPolicy;
};

type InstalledHybrid = {
  receiptPqSigner: PqSigner;
  checkpointPqSigner: PqSigner;
  policy: HybridPolicyConfig;
  built: HybridPolicy;
  rail: HybridPolicy;
  manifest: HybridPolicy;
};

/**
 * Whether the file holding this server's signing key is protected by the OS.
 * `owner-only` is a mode this platform enforces; `unprotected-on-this-platform`
 * is a file whose mode bits are not the access control, or a clear PEM on a
 * platform that could not wrap it. `encrypted-at-rest` is measured: the file
 * holds a DPAPI blob and this process has unprotected it and signed with it.
 */
export type StateProtection =
  | "in-memory"
  | "absent"
  | "owner-only"
  | "unprotected-on-this-platform"
  | "encrypted-at-rest";

export type StatusReport = {
  version: string;
  policy: Record<string, unknown>;
  receiptCount: number;
  chainHead: string | null;
  stateProtection: StateProtection;
};

export type PanelReceipt = {
  payer: string;
  payee: string;
  amount: string;
  currency: string;
  nonce: string;
  ref: string | null;
  hash: string;
  prevHash: string | null;
};

export type PanelCheckpoint = {
  epoch: number;
  startMs: number;
  endMs: number;
  receiptCount: number;
  /** `null` when the checkpoint was signed with its totals withheld. */
  totals: Record<string, string> | null;
  chainHead: string | null;
  /** `null` when the stored checkpoint's encoding is not strict hex. */
  hash: string | null;
};

export type LedgerExport = {
  scenario: "balanced" | "bypass";
  ok: boolean;
  banner: string;
  summary: string;
  receipts: PanelReceipt[];
  gapAfter: number | null;
  settlements: RailSettlement[];
  checkpoints: PanelCheckpoint[];
  findings: Finding[];
  // A balance means nothing without the conditions it was reached under, so
  // the export carries them rather than leaving the reader to assume.
  guarantee: "unconditional" | "conditional";
  warnings: Finding[];
  // And the classes every row landed in: the export is a structure returned
  // for this audit, so it carries the same counts the report does.
  counts: AuditCounts;
};

export type VerifyArgs = {
  /** Issuer key the caller holds out of band; without it the check is self-referential. */
  expectIssuerKeyPem?: string;
  /** Payee key the caller holds out of band, for the countersignature. */
  expectPayeeKeyPem?: string;
  receipt?: SignedReceipt;
  coseHex?: string;
  publicKeyPem?: string;
  counterCoseHex?: string;
  payeePublicKeyPem?: string;
};

type PersistedKeys = {
  receiptPublicPem: string;
  receiptPrivatePem?: string;
  receiptPrivateDpapi?: string;
};

type Persisted = {
  version: 1;
  nextDecision: number;
  keys: PersistedKeys;
  receipts: SignedReceipt[];
  settlements: RailSettlement[];
  checkpoints: SignedCheckpoint[];
  usedNonces: string[];
  consumedDecisions: string[];
  counters: { windowStartMs: number; allowedCount: number; allowedSum: string };
  /** Absent on files written before the journal existed. */
  journal?: JournalEntry[];
  /** Whole hybrid envelopes. Absent on a classic file. */
  hybridReceipts?: HybridReceipt[];
  hybridCheckpoints?: HybridCheckpoint[];
};

function envOr(name: string, fallback: string): string {
  const v = process.env[name];
  return v === undefined || v === "" ? fallback : v;
}

function optionalList(name: string, fallback: readonly string[] | undefined): readonly string[] | undefined {
  const v = process.env[name];
  if (v === undefined) {
    return fallback;
  }
  if (v === "" || v === "*") {
    return undefined;
  }
  return v.split(",").map((s) => s.trim()).filter(Boolean);
}

export function policyFromEnv(): Policy {
  return {
    maxAmount: BigInt(envOr("CEDULON_MAX_AMOUNT", "10")),
    maxCumulative: BigInt(envOr("CEDULON_MAX_CUMULATIVE", "30")),
    maxPayments: Number(envOr("CEDULON_MAX_PAYMENTS", "3")),
    windowMs: Number(envOr("CEDULON_WINDOW_MS", "3600000")),
    allowedPayees: optionalList("CEDULON_ALLOWED_PAYEES", ["payee-1"]),
    allowedCurrencies: optionalList("CEDULON_ALLOWED_CURRENCIES", ["USD"]),
    allowedTools: optionalList("CEDULON_ALLOWED_TOOLS", undefined),
  };
}

/**
 * macOS /var and a TMPDIR that is itself a link put every mkdtemp path behind
 * a symlink the operator did not place. Walking every ancestor then refuses
 * an honest temp directory. Only the temp-root prefix is rewritten; a symlink
 * the caller put under that root (case 76) is still on the path and still
 * refused.
 */
function resolveTmpdirPrefix(input: string): string {
  let tmp: string;
  let resolved: string;
  try {
    tmp = tmpdir();
    resolved = realpathSync(tmp);
  } catch {
    return input;
  }
  if (tmp === resolved) {
    return input;
  }
  const rel = relative(tmp, input);
  if (rel === "" || (rel !== input && !rel.startsWith("..") && !isAbsolute(rel))) {
    return join(resolved, rel);
  }
  return input;
}

// The claim is an exclusive create followed by a write of the pid. A file that
// cannot be read yet is most likely a holder between those two steps. One that
// has stayed unreadable for a minute is a writer that died in between.
const UNREADABLE_LOCK_GRACE_MS = 60_000;

export class CedulonSession {
  readonly engine: PolicyEngine;
  readonly ledger = new RailLedger();
  readonly keys: AdapterKeys;
  readonly receipts: SignedReceipt[] = [];
  /** Whole hybrid receipts. Empty when this session is classic. The hash chain uses `receipts`. */
  readonly hybridReceipts: HybridReceipt[] = [];
  checkpoints: SignedCheckpoint[] = [];
  /** Whole hybrid checkpoints. Empty when this session is classic. */
  hybridCheckpoints: HybridCheckpoint[] = [];
  readonly journal: JournalEntry[] = [];
  readonly payer: string;
  private issuer: Signer;
  /** DPAPI blob last written or loaded. Save writes this; it does not re-protect. */
  private sealedPrivate: string | null = null;
  /** Unprotect succeeded in this process (load or first-save roundtrip). */
  private keyUnprotectOk = false;
  private readonly statePath: string | null;
  /** Fingerprint of the state file as this session last saw it. */
  private lastSeenState: string | null = null;
  private lockDepth = 0;
  /**
   * Phase whose save throws, for the call that passed `failNextStateWrite`.
   * Null on every other call, and cleared when the call returns.
   */
  private armedStateWritePhase: "submitted" | "accepted" | "settled" | null = null;
  /** Set before load so a classic file and a hybrid file are told apart. */
  private hybridMode: "off" | "on" = "off";
  private hybrid: InstalledHybrid | null = null;

  constructor(opts?: {
    policy?: Policy;
    keys?: AdapterKeys;
    statePath?: string | null;
    payer?: string;
    hybrid?: SessionHybridProfile;
  }) {
    this.payer = opts?.payer ?? envOr("CEDULON_PAYER", "payer-1");
    const rawPath = opts?.statePath !== undefined ? opts.statePath : process.env.CEDULON_STATE_PATH || null;
    this.statePath = rawPath ? resolveTmpdirPrefix(rawPath) : null;
    this.engine = new PolicyEngine(opts?.policy ?? policyFromEnv());
    const generated = generateReceiptKeys();
    this.keys = opts?.keys ?? {
      receiptPrivatePem: generated.privateKeyPem,
      receiptPublicPem: generated.publicKeyPem,
    };
    this.issuer = pemSigner(this.keys.receiptPrivatePem, this.keys.receiptPublicPem);
    const selection = selectHybrid(opts);
    if (selection === "bad") {
      throw new Error("pq-signer-failed");
    }
    if (selection === "on") {
      if (!ensureSignProbe()) {
        throw new Error("pq-unsupported-runtime");
      }
      this.hybridMode = "on";
    }
    if (this.statePath) {
      // Read through on load, a symlink at this path lets whoever placed it
      // decide what this server starts up believing. Refusing the path is the
      // only answer that does not depend on write ordering.
      this.assertNoSymlink();
    }
    this.load();
    if (this.hybridMode === "on") {
      this.keys = this.installHybrid(opts?.hybrid);
    }
    if (this.statePath) {
      this.lastSeenState = this.readStateFingerprint();
      this.recoverJournal();
    }
  }

  /**
   * Attach the hybrid profile after load, so the Ed25519 key is the one the
   * file restored. The caller's keys object is not given the PQ signer.
   */
  private installHybrid(option: SessionHybridProfile | undefined): AdapterKeys {
    const profile = option ?? profileFromEnv(this.keys.receiptPublicPem);
    const receipt = asPqSigner(profile.receiptPqSigner);
    const checkpoint = asPqSigner(profile.checkpointPqSigner);
    if (receipt === null || checkpoint === null) {
      throw new Error("pq-signer-failed");
    }
    if (!isPinnedPolicy(profile.rail) || !isPinnedPolicy(profile.manifest)) {
      throw new Error("hybrid-policy-invalid");
    }
    const created = createHybridPolicy(profile.policy);
    if (!created.ok) {
      throw new Error(created.code);
    }
    this.hybrid = {
      receiptPqSigner: receipt,
      checkpointPqSigner: checkpoint,
      policy: profile.policy,
      built: created.policy,
      rail: profile.rail,
      manifest: profile.manifest,
    };
    return {
      receiptPrivatePem: this.keys.receiptPrivatePem,
      receiptPublicPem: this.keys.receiptPublicPem,
      receiptPqSigner: receipt,
    };
  }

  private signersMatchProfile(): boolean {
    if (this.hybrid === null) return true;
    return (
      roleMatches(this.hybrid.built, "receipt", this.keys.receiptPublicPem, this.hybrid.receiptPqSigner.publicKeyPem) &&
      roleMatches(this.hybrid.built, "checkpoint", this.keys.receiptPublicPem, this.hybrid.checkpointPqSigner.publicKeyPem)
    );
  }

  spend(args: SpendArgs, nowMs = Date.now()): SpendOutcome {
    // The grammar admits one spelling per number. BigInt() below would accept
    // "01", " 1" and "0x10" and print them back as canonical decimals, erasing
    // the octets MUST-T8-2 compares - so the text is checked before it is
    // parsed, and a spelling the grammar forbids is refused by name.
    if (!isValidAmountText(args.amount)) {
      return { ok: false, reason: "malformed-amount" };
    }
    // Settle first and save afterwards and a failed save leaves the rail holding
    // a settlement whose receipt exists only in memory. Restart, and it is a
    // settlement with no receipt - the one condition this project exists to make
    // impossible. So the whole thing happens under the lock, and the write is
    // proven possible before any money moves.
    let locked: SpendOutcome | null = null;
    try {
      locked = this.withStateLock(() => {
        if (this.statePath) {
          // The path is checked before the fingerprint, not after. A fingerprint
          // taken through a replaced path answers a question about the
          // attacker's file, and the mismatch it produces is reported as
          // state-conflict - which an operator reads as another writer rather
          // than as a stolen destination. Checking the path first means a
          // hijacked one is named as what it is.
          this.assertNoSymlink();
          if (this.readStateFingerprint() !== this.lastSeenState) {
            return { ok: false, reason: "state-conflict" };
          }
        }
        // Everything from here is undone together if the record cannot be
        // written. A settlement the caller was told failed must not survive in
        // memory, must not reach the ledger, and must not be carried out to disk
        // by the next payment that succeeds.
        const undo = this.snapshot();
        try {
          return this.settleAndRecord(args, nowMs);
        } catch (err) {
          this.restore(undo);
          if ((err as Error)?.message === "cedulon-state-symlink") {
            throw err;
          }
          // A named decoder refusal came from the caller's own wire input
          // (an oversized or malformed manifest, most likely). Reporting it
          // as state-io sends the operator to the disk for a fault that is
          // in the request.
          const refusal = namedDecodeRefusal(err);
          if (refusal !== null) {
            return { ok: false, reason: refusal };
          }
          return { ok: false, reason: "state-io" };
        }
      });
    } catch (err) {
      const message = (err as Error)?.message ?? "";
      if (message.startsWith("cedulon-state-locked")) {
        return { ok: false, reason: `state-locked:${message.split(":")[1] ?? "unknown"}` };
      }
      if (message === "cedulon-state-lock-io") {
        return { ok: false, reason: "state-io" };
      }
      throw err;
    }
    return locked;
  }

  /**
   * External-rail settle. The in-process `gatedSettle` path is unchanged.
   * Order is durable: prepared (reserve) → submitted (before the rail call) →
   * settled | failed. A crash after `submitted` recovers as `indeterminate`
   * and does not return the nonce.
   */
  submitExternal(
    args: SpendArgs,
    rail: ExternalRail,
    nowMs = Date.now(),
    opts?: SubmitExternalOpts,
  ): SpendOutcome {
    if (!isValidAmountText(args.amount)) {
      return { ok: false, reason: "malformed-amount" };
    }
    if (!isValidNonce(args.nonce)) {
      return { ok: false, reason: "nonce-too-short" };
    }
    const failWrite = stateWritePhase(opts?.failNextStateWrite);
    return this.withArmedStateWrite(failWrite, () => {
      let locked: SpendOutcome | null = null;
      try {
        locked = this.withStateLock(() => {
          if (this.statePath) {
            this.assertNoSymlink();
            if (this.readStateFingerprint() !== this.lastSeenState) {
              return { ok: false, reason: "state-conflict" };
            }
          }
          return this.submitExternalLocked(args, rail, nowMs, opts);
        });
      } catch (err) {
        const message = (err as Error)?.message ?? "";
        if (message === "cedulon-rail-crash" || message === "cedulon-injected-crash") {
          throw err;
        }
        if (message.startsWith("cedulon-state-locked")) {
          return { ok: false, reason: `state-locked:${message.split(":")[1] ?? "unknown"}` };
        }
        if (message === "cedulon-state-lock-io") {
          return { ok: false, reason: "state-io" };
        }
        throw err;
      }
      return locked;
    });
  }

  /**
   * Re-present an indeterminate row to a rail that has declared
   * `idempotentSubmit`. The default is to refuse: a second submit on a
   * non-idempotent rail is a double-spend, not a recovery.
   */
  retryIndeterminate(
    nonce: string,
    rail: ExternalRail,
    nowMs = Date.now(),
    opts?: Pick<SubmitExternalOpts, "failNextStateWrite">,
  ): SpendOutcome {
    const failWrite = stateWritePhase(opts?.failNextStateWrite);
    return this.withArmedStateWrite(failWrite, () => {
      let locked: SpendOutcome | null = null;
      try {
        locked = this.withStateLock(() => {
          if (this.statePath) {
            this.assertNoSymlink();
            if (this.readStateFingerprint() !== this.lastSeenState) {
              return { ok: false, reason: "state-conflict" };
            }
          }
          return this.retryIndeterminateLocked(nonce, rail, nowMs);
        });
      } catch (err) {
        const message = (err as Error)?.message ?? "";
        if (message === "cedulon-rail-crash" || message === "cedulon-injected-crash") {
          throw err;
        }
        if (message.startsWith("cedulon-state-locked")) {
          return { ok: false, reason: `state-locked:${message.split(":")[1] ?? "unknown"}` };
        }
        if (message === "cedulon-state-lock-io") {
          return { ok: false, reason: "state-io" };
        }
        throw err;
      }
      return locked;
    });
  }

  /**
   * Leave `indeterminate` only with authenticated extract evidence.
   * A named row settles the current reservation when the extract window
   * covers at least one submission since the reserve. Amount and currency
   * still have to match. The timestamp is compared with the reserve only
   * when this nonce has an earlier reservation (more than one `prepared`
   * row). Then a named row settles only when its timestamp is not before
   * that reserve, and a named row that is before it is not absence: the
   * call returns evidence-mismatch, with no receipt, no release and no
   * journal row. With no earlier reservation, any row named `x402-<nonce>`
   * qualifies. Absence returns the reserve only when no row carries the
   * name and that window covers every such submission. A reversing-entry
   * object does not exist on the wire, so that branch is not implemented
   * here.
   */
  resolveIndeterminate(
    nonce: string,
    evidence: IndeterminateEvidence,
    nowMs = Date.now(),
    opts?: Pick<SubmitExternalOpts, "failNextStateWrite">,
  ): ResolveIndeterminateOutcome {
    const failWrite = stateWritePhase(opts?.failNextStateWrite);
    return this.withArmedStateWrite(failWrite, () => {
      let locked: ResolveIndeterminateOutcome | null = null;
      try {
        locked = this.withStateLock(() => {
          if (this.statePath) {
            this.assertNoSymlink();
            if (this.readStateFingerprint() !== this.lastSeenState) {
              return { ok: false, reason: "state-conflict" };
            }
          }
          return this.resolveIndeterminateLocked(nonce, evidence, nowMs);
        });
      } catch (err) {
        const message = (err as Error)?.message ?? "";
        if (message.startsWith("cedulon-state-locked")) {
          return { ok: false, reason: `state-locked:${message.split(":")[1] ?? "unknown"}` };
        }
        if (message === "cedulon-state-lock-io") {
          return { ok: false, reason: "state-io" };
        }
        throw err;
      }
      return locked;
    });
  }

  /**
   * Discard what this session was holding and take the file as it now stands.
   * A conflict is otherwise permanent - the session keeps a view the disk no
   * longer matches and refuses every write, with no way back short of restarting
   * the process. Returns the nonces this session was holding that the file does
   * not have, so nothing disappears silently.
   */
  reload(): { dropped: string[] } {
    const held = this.receipts.map((r) => r.claims.nonce);
    // A reload that fails leaves the session as it was; an emptied session that
    // later saves writes an empty history over the real one.
    const undo = this.snapshot();
    const sealedPrivate = this.sealedPrivate;
    const keyUnprotectOk = this.keyUnprotectOk;
    const keys = { ...this.keys };
    const issuer = this.issuer;
    const lastSeenState = this.lastSeenState;
    try {
      this.receipts.length = 0;
      this.hybridReceipts.length = 0;
      this.checkpoints = [];
      this.hybridCheckpoints = [];
      this.journal.length = 0;
      this.sealedPrivate = null;
      this.keyUnprotectOk = false;
      this.ledger.restore([]);
      this.engine.store.reset();
      this.load();
      this.lastSeenState = this.readStateFingerprint();
      this.recoverJournal();
    } catch (err) {
      this.restore(undo);
      this.sealedPrivate = sealedPrivate;
      this.keyUnprotectOk = keyUnprotectOk;
      this.keys.receiptPrivatePem = keys.receiptPrivatePem;
      this.keys.receiptPublicPem = keys.receiptPublicPem;
      this.issuer = issuer;
      this.lastSeenState = lastSeenState;
      throw err;
    }
    const now = new Set(this.receipts.map((r) => r.claims.nonce));
    return { dropped: held.filter((nonce) => !now.has(nonce)) };
  }

  /**
   * `phase` is the value read once from this call's option. Null leaves every
   * save alone. The previous value is restored so a call cannot arm the next one.
   */
  private withArmedStateWrite<T>(phase: "submitted" | "accepted" | "settled" | null, body: () => T): T {
    const previous = this.armedStateWritePhase;
    this.armedStateWritePhase = phase;
    try {
      return body();
    } finally {
      this.armedStateWritePhase = previous;
    }
  }

  private snapshot() {
    return {
      receipts: [...this.receipts],
      hybridReceipts: [...this.hybridReceipts],
      settlements: this.ledger.extract(),
      checkpoints: this.checkpoints,
      hybridCheckpoints: [...this.hybridCheckpoints],
      usedNonces: new Set(this.engine.store.usedNonces),
      consumedDecisions: new Set(this.engine.store.consumedDecisions),
      counters: { ...this.engine.store.counters },
      nextDecision: (this.engine as unknown as { nextDecision: number }).nextDecision,
      journal: [...this.journal],
    };
  }

  private restore(snap: ReturnType<CedulonSession["snapshot"]>): void {
    this.receipts.splice(0, this.receipts.length, ...snap.receipts);
    this.hybridReceipts.splice(0, this.hybridReceipts.length, ...snap.hybridReceipts);
    this.ledger.restore(snap.settlements);
    this.checkpoints = snap.checkpoints;
    this.hybridCheckpoints = [...snap.hybridCheckpoints];
    this.engine.store.usedNonces.clear();
    for (const n of snap.usedNonces) this.engine.store.usedNonces.add(n);
    this.engine.store.consumedDecisions.clear();
    for (const d of snap.consumedDecisions) this.engine.store.consumedDecisions.add(d);
    this.engine.store.counters = { ...snap.counters };
    (this.engine as unknown as { nextDecision: number }).nextDecision = snap.nextDecision;
    this.journal.splice(0, this.journal.length, ...snap.journal);
  }

  /** The pinned Ed25519 + ML-DSA pair, checked before any path signs. */
  private hybridPinRefusal(): { ok: false; reason: "issuer-key-mismatch" } | null {
    if (this.hybrid !== null && !this.signersMatchProfile()) {
      return { ok: false, reason: "issuer-key-mismatch" };
    }
    return null;
  }

  private settleAndRecord(args: SpendArgs, nowMs: number): SpendOutcome {
    const pin = this.hybridPinRefusal();
    if (pin) return pin;
    const prev = this.receipts.length === 0 ? null : receiptHash(this.receipts[this.receipts.length - 1]);
    const result = gatedSettleWithLedger(
      this.engine,
      {
        req: {
          amount: BigInt(args.amount),
          currency: args.currency,
          payee: args.payee,
          nonce: args.nonce,
          nowMs,
          tool: args.tool ?? "spend",
        },
        payer: this.payer,
        paymentHeader: "mock",
      },
      this.payKeys(),
      nowMs,
      this.ledger,
      prev,
    );
    if (result.status !== 200) {
      return { ok: false, reason: result.reason };
    }
    const stored = splitStoredReceipt(result.receipt);
    if (this.hybrid !== null && stored.hybrid === null) {
      throw new Error("pq-signer-failed");
    }
    const signed = this.signCheckpointOver([...this.receipts, stored.classic], nowMs);
    this.receipts.push(stored.classic);
    if (stored.hybrid) this.hybridReceipts.push(stored.hybrid);
    this.checkpoints = signed.classic ? [signed.classic] : [];
    this.hybridCheckpoints = signed.hybrid ? [signed.hybrid] : [];
    this.save();
    return { ok: true, receipt: stored.classic };
  }

  /** Classic sessions pass only the two PEMs, so a stray PQ signer on the caller's keys is not used. */
  private payKeys(): AdapterKeys {
    if (this.hybrid === null) {
      return {
        receiptPrivatePem: this.keys.receiptPrivatePem,
        receiptPublicPem: this.keys.receiptPublicPem,
      };
    }
    return this.keys;
  }

  audit(args: AuditArgs = {}) {
    // Over a presented extract, that document is the population and its
    // declared account, rail and window come back as the report's scope.
    // Over this server's own ledger there is no declared population and the
    // report names none; the caller who wants the audit to say what it
    // covered presents the extract that says so.
    const side = args.extract
      ? { extract: args.extract }
      : { settlements: [...this.ledger.extract(), ...(args.extraSettlements ?? [])] };
    if (this.hybrid !== null) {
      const input: Record<string, unknown> = {
        receipts: this.hybridReceipts,
        checkpoints: this.hybridCheckpoints,
        ...side,
        trust: args.trust,
        witnessTrust: args.witnessTrust,
        payeeTrust: args.payeeTrust,
        manifest: args.manifest,
        manifestTrust: args.manifestTrust,
      };
      if (Object.hasOwn(args, "issuerTrust")) {
        input.issuerTrust = args.issuerTrust;
      }
      return auditHybrid(input as HybridRecordsAuditInput, this.hybrid.policy, {
        strict: true,
        rail: this.hybrid.rail,
        manifest: this.hybrid.manifest,
      });
    }
    return audit({
      receipts: this.receipts,
      checkpoints: this.checkpoints,
      ...side,
      trust: args.trust,
      issuerTrust: args.issuerTrust,
      witnessTrust: args.witnessTrust,
      payeeTrust: args.payeeTrust,
      manifest: args.manifest,
      manifestTrust: args.manifestTrust,
    });
  }

  status(): StatusReport {
    return {
      version: MCP_SERVER_VERSION,
      policy: policyDocument(this.engine.policy),
      receiptCount: this.receipts.length,
      chainHead: this.receipts.length === 0 ? null : receiptHash(this.receipts[this.receipts.length - 1]),
      stateProtection: this.stateProtection(),
    };
  }

  /**
   * Said out loud rather than left to be inferred from the absence of an error:
   * a server that writes a private key to disk has to report which protection it
   * actually got.
   */
  stateProtection(): StateProtection {
    if (!this.statePath) {
      return "in-memory";
    }
    let file;
    try {
      // Read back off the file rather than inferred from process.platform. A
      // mount that ignores POSIX modes - a Windows drive seen from WSL, some
      // network shares - accepts the call and leaves the file world-readable,
      // and the claim would have been wrong in exactly the case that matters.
      file = statSync(this.statePath);
    } catch {
      // "There is no file" is a different fact from "the file has no
      // protection", and an operator acting on the second would be chasing a
      // permission problem that does not exist.
      return "absent";
    }
    try {
      // Own file, not a wire ingress — still the same text-to-object gate,
      // so a duplicate member name is the same refusal an extract file gets.
      const parsed = parseIJson(readFileSync(this.statePath, "utf8")) as Persisted;
      const blob = parsed.keys?.receiptPrivateDpapi;
      const pem = parsed.keys?.receiptPrivatePem;
      if (
        typeof blob === "string" &&
        blob.length > 0 &&
        pem === undefined &&
        this.keyUnprotectOk
      ) {
        return "encrypted-at-rest";
      }
    } catch {
      // Unreadable JSON is not a protection claim; the mode walk still answers.
    }
    if ((file.mode & 0o777) !== 0o600) {
      return "unprotected-on-this-platform";
    }
    // Mode 0600 says who can open the file, and the parent says who can replace
    // it - but a grandparent anyone can write lets the parent itself be renamed
    // away, key and all, with a decoy left in its place. So walk up: every
    // directory on the path has to be closed to others, or sticky, which is what
    // makes a shared /tmp safe against exactly that rename.
    let dir = dirname(this.statePath);
    for (;;) {
      let entry;
      try {
        entry = statSync(dir);
      } catch {
        return "unprotected-on-this-platform";
      }
      const openToOthers = (entry.mode & 0o022) !== 0;
      const sticky = (entry.mode & 0o1000) !== 0;
      if (openToOthers && !sticky) {
        return "unprotected-on-this-platform";
      }
      const parent = dirname(dir);
      if (parent === dir) {
        return "owner-only";
      }
      dir = parent;
    }
  }

  /**
   * A path checked once at startup is a path an attacker can replace afterwards,
   * and the directories were never checked at all. Anything symlinked on the way
   * lets whoever placed the link choose where the private key lands.
   */
  private assertNoSymlink(): void {
    if (!this.statePath) {
      return;
    }
    const seen: string[] = [];
    let node = this.statePath;
    for (;;) {
      seen.push(node);
      const parent = dirname(node);
      if (parent === node) {
        break;
      }
      node = parent;
    }
    for (const path of seen) {
      try {
        if (lstatSync(path).isSymbolicLink()) {
          throw new Error("cedulon-state-symlink");
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
          continue;
        }
        throw err;
      }
    }
  }

  /**
   * Reading the fingerprint and then writing leaves a window: two servers that
   * both read before either wrote each saw an unchanged file, and one receipt
   * disappeared with both sides reporting success. An exclusive create is the
   * cheapest thing that actually closes it. A lock whose holder is gone is taken
   * over rather than obeyed forever.
   */
  private withStateLock<T>(run: () => T): T {
    if (!this.statePath || this.lockDepth > 0) {
      // Already held by an outer call - settling and saving happen under one
      // lock, so the payment and the record it needs cannot be separated.
      this.lockDepth += 1;
      try {
        return run();
      } finally {
        this.lockDepth -= 1;
      }
    }
    // The lock now guards the whole settle-and-save, which can run before the
    // state file has ever been written, so its directory has to exist first.
    mkdirSync(dirname(this.statePath), { recursive: true, mode: 0o700 });
    const lockPath = `${this.statePath}.lock`;
    // The lock path decides where a file gets created just as the state path
    // does, so it is guarded the same way.
    try {
      if (lstatSync(lockPath).isSymbolicLink()) {
        throw new Error("cedulon-state-symlink");
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
    }
    this.sweepStaleTemp();
    const claim = () => writeFileSync(lockPath, JSON.stringify({ pid: process.pid }), { flag: "wx", mode: 0o600 });
    try {
      claim();
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
        // The lock sits beside the state file, so a directory that cannot be
        // written refuses the lock before it ever refuses the record. That is
        // the same failure as a write that cannot complete, and the caller has
        // to hear it as a refused payment rather than as a crash: the mapping
        // to state-io lives inside the lock and is unreachable from here.
        throw new Error("cedulon-state-lock-io", { cause: err });
      }
      if (!this.lockHolderIsGone(lockPath)) {
        throw new Error(`cedulon-state-locked:${this.lockHolderPid(lockPath) ?? "unknown"}`);
      }
      rmSync(lockPath, { force: true });
      claim();
    }
    this.lockDepth += 1;
    try {
      return run();
    } finally {
      this.lockDepth -= 1;
      rmSync(lockPath, { force: true });
    }
  }

  private lockHolderPid(lockPath: string): number | null {
    try {
      const pid = (parseIJson(readFileSync(lockPath, "utf8")) as { pid?: unknown }).pid;
      return typeof pid === "number" ? pid : null;
    } catch (err) {
      if (err instanceof Error && err.message === "json-duplicate-key") throw err;
      return null;
    }
  }

  /**
   * A temp file from a write that never finished still holds the signing key in
   * the clear. The writer that left it is gone; nothing else is going to clean
   * it up.
   */
  private sweepStaleTemp(): void {
    if (!this.statePath) {
      return;
    }
    const dir = dirname(this.statePath);
    const prefix = `.${basename(this.statePath)}.`;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.startsWith(prefix) || !entry.endsWith(".tmp")) {
        continue;
      }
      const pid = Number(entry.slice(prefix.length, -".tmp".length));
      if (Number.isFinite(pid) && pid !== process.pid && !this.pidIsGone(pid)) {
        continue;
      }
      rmSync(join(dir, entry), { force: true });
    }
  }

  private pidIsGone(pid: number): boolean {
    try {
      process.kill(pid, 0);
      return false;
    } catch (err) {
      return (err as NodeJS.ErrnoException)?.code !== "EPERM";
    }
  }

  private lockHolderIsGone(lockPath: string): boolean {
    let pid: unknown;
    try {
      pid = (parseIJson(readFileSync(lockPath, "utf8")) as { pid?: unknown }).pid;
    } catch (err) {
      if (err instanceof Error && err.message === "json-duplicate-key") throw err;
      // An empty or partial file is a holder still between the exclusive create
      // and the pid write, so it counts as held. One that stays unreadable for
      // a minute is a writer that died in between and is taken over.
      // A lock stamped in the future, by a file system whose clock runs ahead,
      // also counts as held; refusing for a while is recoverable, two writers
      // are not.
      let st: { mtimeMs: number };
      try {
        st = statSync(lockPath);
      } catch (statErr) {
        if ((statErr as NodeJS.ErrnoException)?.code === "ENOENT") return true;
        return false;
      }
      if (Date.now() - st.mtimeMs < UNREADABLE_LOCK_GRACE_MS) return false;
      return true;
    }
    if (typeof pid !== "number" || pid === process.pid) {
      return true;
    }
    try {
      process.kill(pid, 0);
      return false;
    } catch (err) {
      return (err as NodeJS.ErrnoException)?.code !== "EPERM";
    }
  }

  exportLedger(): LedgerExport {
    const report = this.audit();
    const gap = report.findings.find((f) => f.code === "settlement-without-receipt");
    return {
      scenario: report.ok ? "balanced" : "bypass",
      ok: report.ok,
      banner: report.ok ? "BALANCED" : report.summary,
      summary: report.summary,
      receipts: this.receipts.map((r) => ({
        payer: r.claims.payer,
        payee: r.claims.payee,
        amount: r.claims.amount,
        currency: r.claims.currency,
        nonce: r.claims.nonce,
        ref: r.claims.x402PaymentRef,
        hash: receiptHash(r),
        prevHash: r.claims.prevReceiptHash,
      })),
      gapAfter: gap ? Math.max(this.receipts.length - 1, 0) : null,
      settlements: this.ledger.extract(),
      checkpoints: this.checkpoints.map((cp) => {
        let hash: string | null = null;
        try {
          hash = checkpointHash(cp);
        } catch {
          hash = null;
        }
        return {
          epoch: cp.claims.epoch,
          startMs: cp.claims.startMs,
          endMs: cp.claims.endMs,
          receiptCount: cp.claims.receiptCount,
          totals: cp.claims.totals,
          chainHead: cp.claims.chainHeadHash,
          hash,
        };
      }),
      findings: report.findings,
      guarantee: report.guarantee,
      warnings: report.warnings,
      counts: report.counts,
    };
  }

  /**
   * `expectIssuerKeyPem` / `expectPayeeKeyPem` are the keys the caller already
   * holds. Without them this answers whether the receipt is internally
   * consistent, which any minted key satisfies - so the answer says which
   * question it answered rather than letting the caller assume the stronger one.
   */
  verify(args: VerifyArgs): {
    ok: boolean;
    receipt: boolean;
    countersignature: boolean | null;
    issuerCheckedAgainstSuppliedKey: boolean;
    payeeCheckedAgainstSuppliedKey: boolean | null;
  } {
    // Reading the caller's bytes is where a decoder bound is hit, and this
    // tool's answer to bytes it cannot read is "not verified", never a thrown
    // exception: the caller supplied them, and MUST-T4-19 asks for a refusal
    // rather than a crash.
    let signed: SignedReceipt;
    try {
      signed = receiptFromArgs(args);
    } catch {
      return {
        ok: false,
        receipt: false,
        countersignature: null,
        issuerCheckedAgainstSuppliedKey: args.expectIssuerKeyPem !== undefined,
        payeeCheckedAgainstSuppliedKey: null,
      };
    }
    const hashRefusal =
      hashClaimRefusal("policyHash", signed.claims.policyHash) ??
      hashClaimRefusal("manifestHash", signed.claims.manifestHash, true) ??
      hashClaimRefusal("prevReceiptHash", signed.claims.prevReceiptHash, true);
    if (hashRefusal !== null) {
      return {
        ok: false,
        receipt: false,
        countersignature: signed.counterCoseHex ? false : null,
        issuerCheckedAgainstSuppliedKey: args.expectIssuerKeyPem !== undefined,
        payeeCheckedAgainstSuppliedKey: signed.counterCoseHex
          ? args.expectPayeeKeyPem !== undefined
          : null,
      };
    }
    const receiptOk = verifyReceipt(signed, args.expectIssuerKeyPem);
    // Two questions, so two answers. One flag read as "nothing was checked"
    // whenever either key was missing, including when the issuer had been.
    const issuerCheckedAgainstSuppliedKey = args.expectIssuerKeyPem !== undefined;
    if (!signed.counterCoseHex) {
      return {
        ok: receiptOk,
        receipt: receiptOk,
        countersignature: null,
        issuerCheckedAgainstSuppliedKey,
        payeeCheckedAgainstSuppliedKey: null,
      };
    }
    const counterOk = verifyCounterSignature(signed, args.expectPayeeKeyPem);
    return {
      ok: receiptOk && counterOk,
      receipt: receiptOk,
      countersignature: counterOk,
      issuerCheckedAgainstSuppliedKey,
      payeeCheckedAgainstSuppliedKey: args.expectPayeeKeyPem !== undefined,
    };
  }

  private submitExternalLocked(
    args: SpendArgs,
    rail: ExternalRail,
    nowMs: number,
    opts?: SubmitExternalOpts,
  ): SpendOutcome {
    const row = {
      nonce: args.nonce,
      amount: args.amount,
      currency: args.currency,
      payee: args.payee,
    };
    const undo = this.snapshot();
    let durable = false;
    try {
      if (this.hybrid !== null) {
        const pin = this.hybridPinRefusal();
        if (pin) return pin;
        const existing = this.foldedIntent(args.nonce);
        if (existing?.phase === "accepted") {
          if (existing.amount !== args.amount || existing.currency !== args.currency || existing.payee !== args.payee) {
            return { ok: false, reason: "evidence-mismatch" };
          }
          return this.persistHybridSettled(args, nowMs, existing.atMs);
        }
      }
      const decision = this.engine.evaluate({
        amount: BigInt(args.amount),
        currency: args.currency,
        payee: args.payee,
        nonce: args.nonce,
        nowMs,
        tool: args.tool ?? "spend",
      });
      if (!decision.allow) {
        return { ok: false, reason: decision.reason };
      }
      this.appendJournal({ ...row, phase: "prepared", atMs: nowMs });
      this.save();
      durable = true;
      if (opts?.crashAfter === "prepared") {
        throw new Error("cedulon-injected-crash");
      }
      const submitted = this.recordSubmitted(row, nowMs);
      if (submitted) return submitted;
      if (opts?.crashAfter === "submitted") {
        throw new Error("cedulon-injected-crash");
      }
      let result: "settled" | "failed";
      try {
        result = rail.submit(row);
      } catch (err) {
        const message = (err as Error)?.message ?? "";
        if (message === "cedulon-rail-crash" || message === "cedulon-injected-crash") {
          throw err;
        }
        this.markIndeterminate(row, nowMs);
        return { ok: false, reason: "state-io" };
      }
      if (result === "failed") {
        // MUST-T12-2: the rail answered before the record was lost, so the
        // payment never became indeterminate and the reserve is returned.
        this.engine.release(args.nonce, BigInt(args.amount), this.reservedAtMs(args.nonce));
        this.appendJournal({ ...row, phase: "failed", atMs: nowMs });
        this.save();
        return { ok: false, reason: "rail-failed" };
      }
      if (this.hybrid !== null) {
        const refused = this.recordAccepted(row, nowMs);
        if (refused) return refused;
        return this.persistHybridSettled(args, nowMs, nowMs);
      }
      const receipt = this.persistCutSettled(args, nowMs, nowMs);
      return { ok: true, receipt };
    } catch (err) {
      if (!durable) {
        this.restore(undo);
      }
      const message = (err as Error)?.message ?? "";
      if (message === "cedulon-rail-crash" || message === "cedulon-injected-crash") {
        throw err;
      }
      if ((err as Error)?.message === "cedulon-state-symlink") {
        throw err;
      }
      if (durable) {
        return { ok: false, reason: "state-io" };
      }
      const refusal = namedDecodeRefusal(err);
      if (refusal !== null) {
        return { ok: false, reason: refusal };
      }
      return { ok: false, reason: "state-io" };
    }
  }

  private cutSettledReceipt(args: SpendArgs, nowMs: number): { classic: SignedReceipt; hybrid: HybridReceipt | null } {
    const prev = this.receipts.length === 0 ? null : receiptHash(this.receipts[this.receipts.length - 1]);
    const policyHash = createHash("sha256")
      .update(canonical(policyDocument(this.engine.policy)))
      .digest("hex");
    const claims: SpendReceiptClaims = {
      payer: this.payer,
      payee: args.payee,
      amount: args.amount,
      currency: args.currency,
      policyHash,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: `x402-${args.nonce}`,
      timestampMs: nowMs,
      nonce: args.nonce,
      prevReceiptHash: prev,
      outcome: "settled",
    };
    if (this.hybrid !== null) {
      const hybrid = signHybridReceipt(claims, this.issuer, this.hybrid.receiptPqSigner);
      return { classic: hybrid.receipt, hybrid };
    }
    return { classic: signReceipt(claims, this.issuer), hybrid: null };
  }

  private retryIndeterminateLocked(nonce: string, rail: ExternalRail, nowMs: number): SpendOutcome {
    const folded = this.foldedIntent(nonce);
    if (!folded || folded.phase !== "indeterminate") {
      return { ok: false, reason: "not-indeterminate" };
    }
    if (rail.idempotentSubmit !== true) {
      return { ok: false, reason: "rail-not-idempotent" };
    }
    const pin = this.hybridPinRefusal();
    if (pin) return pin;
    const row = {
      nonce: folded.nonce,
      amount: folded.amount,
      currency: folded.currency,
      payee: folded.payee,
    };
    const submitted = this.recordSubmitted(row, nowMs);
    if (submitted) return submitted;
    let result: "settled" | "failed";
    try {
      result = rail.submit(row);
    } catch (err) {
      const message = (err as Error)?.message ?? "";
      if (message === "cedulon-rail-crash" || message === "cedulon-injected-crash") {
        throw err;
      }
      this.markIndeterminate(row, nowMs);
      return { ok: false, reason: "state-io" };
    }
    if (result === "failed") {
      // MUST-T12-4: a plain "failed" from a rail the issuer does not control
      // is not authenticated evidence. The payment stays indeterminate and
      // the authority to spend is not returned.
      this.markIndeterminate(row, nowMs);
      return { ok: false, reason: "rail-failed-unverified" };
    }
    if (this.hybrid !== null) {
      const refused = this.recordAccepted(row, nowMs);
      if (refused) return refused;
    }
    return this.recordExternalSettled(row, nowMs, nowMs);
  }

  private resolveIndeterminateLocked(
    nonce: string,
    evidence: IndeterminateEvidence,
    nowMs: number,
  ): ResolveIndeterminateOutcome {
    const folded = this.foldedIntent(nonce);
    if (!folded || folded.phase !== "indeterminate") {
      return { ok: false, reason: "not-indeterminate" };
    }
    // A missing object, a missing extract, or a rail key that is not a
    // non-empty string must not fall through to the unpinned check. That
    // check accepts the key the extract carries. Each member is read once,
    // and the extract is copied, so the key checked is the key used and the
    // body verified is the body read below; an input that cannot be copied
    // as data is refused.
    let railKeyPem: string;
    let extract: SignedRailExtract;
    try {
      const presented = evidence as { extract?: unknown; railKeyPem?: unknown } | null;
      if (presented === null || typeof presented !== "object") {
        return { ok: false, reason: "evidence-unverified" };
      }
      const key = presented.railKeyPem;
      const signed = presented.extract;
      if (typeof key !== "string" || key.length === 0 || signed === null || typeof signed !== "object") {
        return { ok: false, reason: "evidence-unverified" };
      }
      railKeyPem = key;
      extract = structuredClone(signed) as SignedRailExtract;
    } catch {
      return { ok: false, reason: "evidence-unverified" };
    }
    if (this.hybrid !== null) {
      const verdict = verifyHybridRailExtract(extract, this.hybrid.rail);
      if (!verdict.ok) {
        return { ok: false, reason: "evidence-unverified" };
      }
      const pinned = this.hybrid.rail.classicIssuerKeys("receipt");
      if (pinned.length !== 1 || !sameSpkiKey(railKeyPem, pinned[0] ?? "")) {
        return { ok: false, reason: "evidence-unverified" };
      }
    } else if (!verifyRailExtract(extract, railKeyPem)) {
      return { ok: false, reason: "evidence-unverified" };
    }
    const times = this.submittedTimesSinceReserve(nonce);
    if (times.length === 0) {
      return { ok: false, reason: "not-indeterminate" };
    }
    const { windowStartMs, windowEndMs, settlements } = extract.body;
    const covered = (atMs: number) => atMs >= windowStartMs && atMs < windowEndMs;
    const ref = `x402-${nonce}`;
    const reservedAt = this.reservedAtMs(nonce);
    // Before this reserve only when the nonce was reserved earlier. A first
    // use has no prior attempt under this name, and a rail clock behind the
    // issuer still names this reservation. When the rule applies it is
    // strict: no clock-skew allowance, and the extract's clockSkewMs is not
    // applied here.
    const earlier = this.hasEarlierReservation(nonce);
    const hit = settlements.find(
      (row) => row.ref === ref && (!earlier || row.timestampMs >= reservedAt),
    );
    if (hit) {
      // A named row is the rail's record of an attempt this window covers.
      // A later failed retry in another window does not hide that row.
      if (!times.some(covered)) {
        return { ok: false, reason: "window-not-covering" };
      }
      if (hit.amount !== folded.amount || hit.currency !== folded.currency) {
        return { ok: false, reason: "evidence-mismatch" };
      }
      const pin = this.hybridPinRefusal();
      if (pin) return pin;
      const receipt = this.recordExternalSettled(
        {
          nonce: folded.nonce,
          amount: folded.amount,
          currency: folded.currency,
          payee: folded.payee,
        },
        nowMs,
        hit.timestampMs,
      );
      return receipt;
    }
    // With an earlier reservation, a named row before this reserve does not
    // qualify, and it is not proof the rail left this reservation unsettled.
    // Amount and currency stay the check on a row that does qualify. Absence
    // runs only when no row carries the name.
    if (earlier && settlements.some((row) => row.ref === ref)) {
      return { ok: false, reason: "evidence-mismatch" };
    }
    // Every attempt since the reserve may be the one the rail took; absence
    // is evidence only over a window that covers all of them.
    for (const t of times) {
      if (!covered(t)) {
        return { ok: false, reason: "window-not-covering" };
      }
    }
    this.engine.release(folded.nonce, BigInt(folded.amount), this.reservedAtMs(folded.nonce));
    this.appendJournal({
      nonce: folded.nonce,
      amount: folded.amount,
      currency: folded.currency,
      payee: folded.payee,
      phase: "failed",
      atMs: nowMs,
    });
    this.save();
    return { ok: true, released: true };
  }

  private persistCutSettled(
    args: SpendArgs,
    nowMs: number,
    receiptTimestampMs: number,
  ): SignedReceipt {
    const { cut, signed } = this.signSettledCut(args, nowMs, receiptTimestampMs);
    this.commitSettledCut(cut, signed, args, nowMs, receiptTimestampMs);
    this.save();
    return cut.classic;
  }

  /**
   * The submitted row is durable only when this save completes. The snapshot
   * is taken before the append, so a failure puts memory back to what the
   * file holds and the caller hears state-io. The rail has not been called.
   * A symlink is restored and still thrown. Any other failure is state-io;
   * the reason is not taken from the error text.
   */
  private recordSubmitted(
    row: { nonce: string; amount: string; currency: string; payee: string },
    nowMs: number,
  ): { ok: false; reason: "state-io" } | null {
    const undo = this.snapshot();
    try {
      this.appendJournal({ ...row, phase: "submitted", atMs: nowMs });
      this.save();
      return null;
    } catch (err) {
      this.restore(undo);
      if ((err as Error)?.message === "cedulon-state-symlink") {
        throw err;
      }
      return { ok: false, reason: "state-io" };
    }
  }

  /**
   * The accepted row is durable only when this save completes. The snapshot
   * is taken before the append, so a failure puts memory back to what the
   * file holds (still submitted) and the caller hears state-io. A symlink is
   * restored and still thrown. Any other failure is state-io; the reason is
   * not taken from the error text.
   */
  private recordAccepted(
    row: { nonce: string; amount: string; currency: string; payee: string },
    nowMs: number,
  ): { ok: false; reason: "state-io" } | null {
    const undo = this.snapshot();
    try {
      this.appendJournal({ ...row, phase: "accepted", atMs: nowMs });
      this.save();
      return null;
    } catch (err) {
      this.restore(undo);
      if ((err as Error)?.message === "cedulon-state-symlink") {
        throw err;
      }
      return { ok: false, reason: "state-io" };
    }
  }

  /**
   * The signer is asked before anything is stored. Its failure is a named
   * refusal and the reservation stays as it was. The write that follows is
   * the same snapshot a classic state write uses: a failure puts memory back
   * and the caller hears state-io, so memory and the state file agree.
   * A symlink is still thrown.
   */
  private persistHybridSettled(
    args: SpendArgs,
    nowMs: number,
    receiptTimestampMs: number,
  ): SpendOutcome {
    let signedCut: ReturnType<CedulonSession["signSettledCut"]>;
    try {
      signedCut = this.signSettledCut(args, nowMs, receiptTimestampMs);
    } catch (err) {
      return { ok: false, reason: namedSignerRefusal(err) };
    }
    const undo = this.snapshot();
    try {
      this.commitSettledCut(signedCut.cut, signedCut.signed, args, nowMs, receiptTimestampMs);
      this.save();
    } catch (err) {
      this.restore(undo);
      if ((err as Error)?.message === "cedulon-state-symlink") {
        throw err;
      }
      return { ok: false, reason: "state-io" };
    }
    return { ok: true, receipt: signedCut.cut.classic };
  }

  private signSettledCut(args: SpendArgs, nowMs: number, receiptTimestampMs: number) {
    const cut = this.cutSettledReceipt(args, receiptTimestampMs);
    const signed = this.signCheckpointOver([...this.receipts, cut.classic], nowMs);
    return { cut, signed };
  }

  private commitSettledCut(
    cut: { classic: SignedReceipt; hybrid: HybridReceipt | null },
    signed: { classic: SignedCheckpoint | null; hybrid: HybridCheckpoint | null },
    args: SpendArgs,
    nowMs: number,
    receiptTimestampMs: number,
  ): void {
    this.receipts.push(cut.classic);
    if (cut.hybrid) this.hybridReceipts.push(cut.hybrid);
    this.ledger.record({
      ref: cut.classic.claims.x402PaymentRef ?? `x402-${args.nonce}`,
      amount: args.amount,
      currency: args.currency,
      timestampMs: receiptTimestampMs,
    });
    this.checkpoints = signed.classic ? [signed.classic] : [];
    this.hybridCheckpoints = signed.hybrid ? [signed.hybrid] : [];
    this.appendJournal({
      nonce: args.nonce,
      amount: args.amount,
      currency: args.currency,
      payee: args.payee,
      phase: "settled",
      atMs: nowMs,
    });
  }

  private recordExternalSettled(
    row: { nonce: string; amount: string; currency: string; payee: string },
    nowMs: number,
    receiptTimestampMs: number,
  ): SpendOutcome {
    const pin = this.hybridPinRefusal();
    if (pin) return pin;
    const args = { amount: row.amount, currency: row.currency, payee: row.payee, nonce: row.nonce };
    if (this.hybrid !== null) {
      return this.persistHybridSettled(args, nowMs, receiptTimestampMs);
    }
    return {
      ok: true,
      receipt: this.persistCutSettled(args, nowMs, receiptTimestampMs),
    };
  }

  private foldedIntent(nonce: string): FoldedIntent | undefined {
    return foldJournal(this.journal).find((row) => row.nonce === nonce);
  }

  private hasEarlierReservation(nonce: string): boolean {
    // More than one prepared row: this nonce was reserved, then reserved again.
    let prepared = 0;
    for (const entry of this.journal) {
      if (entry.nonce === nonce && entry.phase === "prepared") {
        prepared += 1;
        if (prepared > 1) {
          return true;
        }
      }
    }
    return false;
  }

  private reservedAtMs(nonce: string): number {
    // A nonce the rail refused can be reserved again; the reserve being released
    // is the latest one. A reserve with no prepared row has no known time; it is
    // not refunded to any window.
    for (let i = this.journal.length - 1; i >= 0; i--) {
      const entry = this.journal[i];
      if (entry.nonce === nonce && entry.phase === "prepared") {
        return entry.atMs;
      }
    }
    return Number.NEGATIVE_INFINITY;
  }

  private submittedTimesSinceReserve(nonce: string): number[] {
    let times: number[] = [];
    for (const entry of this.journal) {
      if (entry.nonce !== nonce) {
        continue;
      }
      if (entry.phase === "prepared") {
        times = [];
      } else if (entry.phase === "submitted") {
        times.push(entry.atMs);
      }
    }
    return times;
  }

  private appendJournal(entry: JournalEntry): void {
    this.journal.push(entry);
  }

  /**
   * A rail that throws gave no answer; the payment may or may not have moved,
   * which is indeterminate (MUST-T12-4) — the same row a restart would write,
   * written now so this session can retry or resolve it.
   */
  private markIndeterminate(
    row: { nonce: string; amount: string; currency: string; payee: string },
    nowMs: number,
  ): void {
    this.appendJournal({ ...row, phase: "indeterminate", atMs: nowMs });
    try {
      this.save();
    } catch (err) {
      if ((err as Error)?.message === "cedulon-state-symlink") {
        throw err;
      }
      // Any other write failure leaves the row in memory. Disk stays at
      // `submitted`, and a restart folds that line to the same phase.
    }
  }

  private recoverJournal(nowMs = Date.now()): void {
    let dirty = false;
    for (const row of foldJournal(this.journal)) {
      if (row.phase === "prepared") {
        this.engine.release(row.nonce, BigInt(row.amount), this.reservedAtMs(row.nonce));
        this.appendJournal({
          nonce: row.nonce,
          amount: row.amount,
          currency: row.currency,
          payee: row.payee,
          phase: "failed",
          atMs: nowMs,
        });
        dirty = true;
        continue;
      }
      if (row.phase === "submitted") {
        this.appendJournal({
          nonce: row.nonce,
          amount: row.amount,
          currency: row.currency,
          payee: row.payee,
          phase: "indeterminate",
          atMs: nowMs,
        });
        dirty = true;
      }
    }
    if (dirty) {
      this.save();
    }
  }

  private signCheckpointOver(
    receipts: SignedReceipt[],
    nowMs: number,
  ): { classic: SignedCheckpoint | null; hybrid: HybridCheckpoint | null } {
    if (receipts.length === 0) {
      return { classic: null, hybrid: null };
    }
    const times = receipts.map((r) => r.claims.timestampMs);
    const startMs = Math.min(...times);
    const endMs = Math.max(Math.max(...times) + 1, nowMs + 1);
    const claims = buildCheckpointClaims(1, receipts, startMs, endMs, null);
    if (this.hybrid !== null) {
      const hybrid = signHybridCheckpoint(claims, this.issuer, this.hybrid.checkpointPqSigner);
      return { classic: hybrid.checkpoint, hybrid };
    }
    return { classic: signCheckpoint(claims, this.issuer), hybrid: null };
  }

  private loadHybridRecords(parsed: Persisted): void {
    if (!Object.hasOwn(parsed, "hybridReceipts")) {
      if (parsed.receipts.length > 0) throw new Error("pq-signature-missing");
      this.receipts.splice(0, this.receipts.length);
      this.hybridReceipts.splice(0, this.hybridReceipts.length);
    } else {
      const list = parsed.hybridReceipts;
      if (!Array.isArray(list) || list.length > AUDIT_MAX_RECEIPTS) {
        throw new Error("cedulon-state-unreadable");
      }
      const envelopes: HybridReceipt[] = [];
      for (const row of list) {
        if (!isStoredHybridReceipt(row)) throw new Error("pq-signature-missing");
        envelopes.push(row);
      }
      this.hybridReceipts.splice(0, this.hybridReceipts.length, ...envelopes);
      this.receipts.splice(0, this.receipts.length, ...envelopes.map((row) => row.receipt));
    }
    if (!Object.hasOwn(parsed, "hybridCheckpoints")) {
      if (parsed.checkpoints.length > 0) throw new Error("pq-signature-missing");
      this.checkpoints = [];
      this.hybridCheckpoints = [];
      return;
    }
    const list = parsed.hybridCheckpoints;
    if (!Array.isArray(list) || list.length > AUDIT_MAX_CHECKPOINTS) {
      throw new Error("cedulon-state-unreadable");
    }
    const envelopes: HybridCheckpoint[] = [];
    for (const row of list) {
      if (!isStoredHybridCheckpoint(row)) throw new Error("pq-signature-missing");
      envelopes.push(row);
    }
    this.hybridCheckpoints = envelopes;
    this.checkpoints = envelopes.map((row) => row.checkpoint);
  }

  private load(): void {
    if (!this.statePath) {
      this.issuer = pemSigner(this.keys.receiptPrivatePem, this.keys.receiptPublicPem);
      return;
    }
    let raw: string;
    try {
      raw = readFileSync(this.statePath, "utf8");
    } catch (err) {
      // Only a file that is not there is a fresh start; a file that exists and
      // cannot be read (permissions, a scanner holding it, a directory) is the
      // same as one that does not parse — starting from zero would rename over
      // it on the first save and drop every receipt and the key.
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        this.issuer = pemSigner(this.keys.receiptPrivatePem, this.keys.receiptPublicPem);
        return;
      }
      throw new Error("cedulon-state-unreadable", { cause: err });
    }
    let parsed: Persisted;
    try {
      parsed = parseIJson(raw) as Persisted;
    } catch (err) {
      if (err instanceof Error && err.message === "json-duplicate-key") throw err;
      // A file that does not parse is not an empty ledger. Starting from zero
      // here would quietly drop every receipt the state was holding.
      throw new Error("cedulon-state-unreadable");
    }
    if (parsed.version !== 1) {
      throw new Error("cedulon-state-version");
    }
    const hybridFile = Object.hasOwn(parsed, "hybridReceipts") || Object.hasOwn(parsed, "hybridCheckpoints");
    if (this.hybridMode === "off" && hybridFile) {
      throw new Error("cedulon-state-version");
    }
    this.keys.receiptPublicPem = parsed.keys.receiptPublicPem;
    const blob = parsed.keys.receiptPrivateDpapi;
    if (typeof blob === "string" && blob.length > 0) {
      const result = unprotectPrivatePemDetailed(blob);
      if (!result.ok) {
        throw new Error(`cedulon-state-key-unreadable: ${result.reason}`);
      }
      this.keys.receiptPrivatePem = result.pem;
      this.sealedPrivate = blob;
      this.keyUnprotectOk = true;
    } else if (typeof parsed.keys.receiptPrivatePem === "string") {
      this.keys.receiptPrivatePem = parsed.keys.receiptPrivatePem;
      this.sealedPrivate = null;
      this.keyUnprotectOk = false;
    } else {
      throw new Error("cedulon-state-key-unreadable: missing-private-key");
    }
    if (this.hybridMode === "on") {
      this.loadHybridRecords(parsed);
    } else {
      this.receipts.splice(0, this.receipts.length, ...parsed.receipts);
      this.checkpoints = parsed.checkpoints;
    }
    for (const row of parsed.settlements) {
      this.ledger.record(row);
    }
    for (const n of parsed.usedNonces) {
      this.engine.store.usedNonces.add(n);
    }
    for (const d of parsed.consumedDecisions) {
      this.engine.store.consumedDecisions.add(d);
    }
    this.engine.store.counters = {
      windowStartMs: parsed.counters.windowStartMs,
      allowedCount: parsed.counters.allowedCount,
      allowedSum: BigInt(parsed.counters.allowedSum),
    };
    (this.engine as unknown as { nextDecision: number }).nextDecision = parsed.nextDecision;
    this.journal.splice(0, this.journal.length, ...(Array.isArray(parsed.journal) ? parsed.journal : []));
    this.issuer = pemSigner(this.keys.receiptPrivatePem, this.keys.receiptPublicPem);
  }

  private save(): void {
    if (!this.statePath) {
      return;
    }
    const payload: Persisted = {
      version: 1,
      nextDecision: (this.engine as unknown as { nextDecision: number }).nextDecision,
      keys: this.keysForDisk(),
      receipts: this.receipts,
      settlements: this.ledger.extract(),
      checkpoints: this.checkpoints,
      usedNonces: [...this.engine.store.usedNonces],
      consumedDecisions: [...this.engine.store.consumedDecisions],
      counters: {
        windowStartMs: this.engine.store.counters.windowStartMs,
        allowedCount: this.engine.store.counters.allowedCount,
        allowedSum: this.engine.store.counters.allowedSum.toString(),
      },
      journal: this.journal,
    };
    if (this.hybrid !== null) {
      payload.hybridReceipts = this.hybridReceipts;
      payload.hybridCheckpoints = this.hybridCheckpoints;
    }
    // On Windows the private key is a DPAPI blob already in hand; this write
    // does not Protect again. POSIX still writes the PEM, and so does a first
    // Windows save that could not wrap the key.
    // writeFileSync truncates before it writes - a crash in between leaves a
    // short file that the next start would read as the whole ledger. Write to a
    // temporary name in the same directory, then rename: on POSIX and on NTFS
    // the swap is atomic, so a reader sees the old file or the new one.
    const dir = dirname(this.statePath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.assertNoSymlink();
    this.writeLocked(dir, payload);
  }

  private keysForDisk(): PersistedKeys {
    if (this.sealedPrivate) {
      return {
        receiptPublicPem: this.keys.receiptPublicPem,
        receiptPrivateDpapi: this.sealedPrivate,
      };
    }
    let blob: string | null = null;
    try {
      blob = protectPrivatePem(this.keys.receiptPrivatePem);
    } catch {
      blob = null;
    }
    if (blob) {
      const back = unprotectPrivatePem(blob);
      if (back === this.keys.receiptPrivatePem) {
        this.sealedPrivate = blob;
        this.keyUnprotectOk = true;
        return {
          receiptPublicPem: this.keys.receiptPublicPem,
          receiptPrivateDpapi: blob,
        };
      }
    }
    return {
      receiptPublicPem: this.keys.receiptPublicPem,
      receiptPrivatePem: this.keys.receiptPrivatePem,
    };
  }

  private writeLocked(dir: string, payload: Persisted): void {
    if (!this.statePath) {
      return;
    }
    this.withStateLock(() => {
      // Atomic writes stop a torn file; they do not stop a lost one. Two servers
      // sharing a state path both load it, both append, and the later rename
      // wins - the other one's receipt is simply gone. Comparing under the lock
      // turns that into a loud stop.
      const current = this.readStateFingerprint();
      if (current !== this.lastSeenState) {
        throw new Error("cedulon-state-conflict");
      }
      this.writeState(dir, payload);
    });
  }

  private writeState(dir: string, payload: Persisted): void {
    if (!this.statePath) {
      return;
    }
    const phase = this.armedStateWritePhase;
    if (phase !== null) {
      const journal = payload.journal;
      const last = journal === undefined || journal.length === 0 ? undefined : journal[journal.length - 1];
      if (last !== undefined && last.phase === phase) {
        this.armedStateWritePhase = null;
        // Before the temp file exists, so a caught fault leaves the previous
        // file byte for byte. The message is not a refusal name: the catch that
        // owns the write decides state-io, and a symlink still throws its own.
        throw new Error("cedulon-state-write-failed");
      }
    }
    const tmp = join(dir, `.${basename(this.statePath)}.${process.pid}.tmp`);
    writeFileSync(tmp, `${JSON.stringify(payload)}\n`, { mode: 0o600 });
    try {
      renameSync(tmp, this.statePath);
    } catch (err) {
      rmSync(tmp, { force: true });
      throw err;
    }
    this.lastSeenState = this.readStateFingerprint();
  }

  /** What the state file looked like the last time this session agreed with it. */
  private readStateFingerprint(): string | null {
    if (!this.statePath) {
      return null;
    }
    try {
      return createHash("sha256").update(readFileSync(this.statePath)).digest("hex");
    } catch {
      return null;
    }
  }
}

/** The cose package does not export its PEM text bound. Files are refused before they are read. */
const PEM_TEXT_MAX = 4096;
const NAMED_REFUSAL = /^[a-z0-9-]{1,64}$/;

function stateWritePhase(value: unknown): "submitted" | "accepted" | "settled" | null {
  if (value === "submitted" || value === "accepted" || value === "settled") return value;
  return null;
}

function selectHybrid(opts: { hybrid?: SessionHybridProfile } | undefined): "off" | "on" | "bad" {
  if (opts !== undefined && opts.hybrid !== undefined) return "on";
  const flag = process.env.CEDULON_HYBRID_PROFILE;
  if (flag === undefined || flag === "" || flag === "0") return "off";
  if (flag === "1") return "on";
  return "bad";
}

function namedSignerRefusal(err: unknown): string {
  const message = err instanceof Error ? err.message : "";
  return NAMED_REFUSAL.test(message) ? message : "pq-signer-failed";
}

function asPqSigner(value: PqSigner | undefined): PqSigner | null {
  if (value === undefined || value === null || typeof value !== "object") return null;
  if (value.alg !== -50 || typeof value.sign !== "function" || typeof value.publicKeyPem !== "string") return null;
  return value;
}

function roleMatches(policy: HybridPolicy, role: "receipt" | "checkpoint", edPem: string, pqPem: string): boolean {
  try {
    const found = policy.find(role, kidFromPublicKeyPem(edPem), kidFromPublicKeyPem(pqPem));
    return found !== undefined;
  } catch {
    return false;
  }
}

function readConfiguredPem(path: string | undefined): string {
  if (typeof path !== "string" || path.length === 0) throw new Error("pq-signer-failed");
  let listed;
  try {
    listed = lstatSync(path);
  } catch {
    throw new Error("pq-signer-failed");
  }
  if (listed.isSymbolicLink() || !listed.isFile() || listed.size > PEM_TEXT_MAX) {
    throw new Error("pq-signer-failed");
  }
  const text = readFileSync(path, "utf8");
  if (text.length > PEM_TEXT_MAX) throw new Error("pq-signer-failed");
  return text;
}

function pairPolicy(edPem: string, pqPem: string, issuerId: string): HybridPolicy {
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId,
    receiptPairs: [{ ed25519Spki: edPem, mlDsa87Spki: pqPem }],
    checkpointPairs: [{ ed25519Spki: edPem, mlDsa87Spki: pqPem }],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function profileFromEnv(edPublicPem: string): SessionHybridProfile {
  let receiptSigner: PqSigner;
  let checkpointSigner: PqSigner;
  try {
    receiptSigner = pemPqSigner(
      readConfiguredPem(process.env.CEDULON_RECEIPT_PQ_PRIVATE_PEM_FILE),
      readConfiguredPem(process.env.CEDULON_RECEIPT_PQ_PUBLIC_PEM_FILE),
    );
    checkpointSigner = pemPqSigner(
      readConfiguredPem(process.env.CEDULON_CHECKPOINT_PQ_PRIVATE_PEM_FILE),
      readConfiguredPem(process.env.CEDULON_CHECKPOINT_PQ_PUBLIC_PEM_FILE),
    );
  } catch (err) {
    throw new Error(namedSignerRefusal(err));
  }
  const receiptPublic = receiptSigner.publicKeyPem;
  const checkpointPublic = checkpointSigner.publicKeyPem;
  return {
    receiptPqSigner: receiptSigner,
    checkpointPqSigner: checkpointSigner,
    policy: {
      mode: "hybrid",
      issuerId: "cedulon-mcp",
      receiptPairs: [{ ed25519Spki: edPublicPem, mlDsa87Spki: receiptPublic }],
      checkpointPairs: [{ ed25519Spki: edPublicPem, mlDsa87Spki: checkpointPublic }],
    },
    rail: pairPolicy(
      readConfiguredPem(process.env.CEDULON_RAIL_ED_SPKI_FILE),
      readConfiguredPem(process.env.CEDULON_RAIL_ML_DSA_SPKI_FILE),
      "cedulon-mcp-rail",
    ),
    manifest: pairPolicy(
      readConfiguredPem(process.env.CEDULON_MANIFEST_ED_SPKI_FILE),
      readConfiguredPem(process.env.CEDULON_MANIFEST_ML_DSA_SPKI_FILE),
      "cedulon-mcp-manifest",
    ),
  };
}

function splitStoredReceipt(receipt: SignedReceipt | HybridReceipt): { classic: SignedReceipt; hybrid: HybridReceipt | null } {
  const row = receipt as Partial<HybridReceipt>;
  if (row.hybrid === 1 && typeof row.pqCoseHex === "string" && row.receipt !== undefined) {
    return { classic: row.receipt, hybrid: row as HybridReceipt };
  }
  return { classic: receipt as SignedReceipt, hybrid: null };
}

function isStoredHybridReceipt(value: unknown): value is HybridReceipt {
  if (value === null || typeof value !== "object") return false;
  const row = value as Partial<HybridReceipt>;
  return (
    row.hybrid === 1 &&
    typeof row.pqCoseHex === "string" &&
    row.pqCoseHex.length > 0 &&
    row.receipt !== undefined &&
    typeof row.receipt.coseHex === "string"
  );
}

function isStoredHybridCheckpoint(value: unknown): value is HybridCheckpoint {
  if (value === null || typeof value !== "object") return false;
  const row = value as Partial<HybridCheckpoint>;
  return (
    row.hybrid === 1 &&
    typeof row.pqCoseHex === "string" &&
    row.pqCoseHex.length > 0 &&
    row.checkpoint !== undefined &&
    typeof row.checkpoint.coseHex === "string"
  );
}

export function receiptFromArgs(args: VerifyArgs): SignedReceipt {
  if (args.receipt) {
    return args.receipt;
  }
  const coseHex = String(args.coseHex ?? "");
  const publicKeyPem = String(args.publicKeyPem ?? "");
  if (!coseHex || !publicKeyPem) {
    throw new Error("verify-receipt-args");
  }
  const msg = decodeCoseSign1(hexToBytes(coseHex));
  return {
    claims: claimsFromCbor(msg.payload),
    signature: Buffer.from(msg.signature).toString("base64"),
    publicKeyPem,
    encoding: "cose",
    coseHex,
    counterCoseHex: args.counterCoseHex,
    payeePublicKeyPem: args.payeePublicKeyPem,
  };
}
