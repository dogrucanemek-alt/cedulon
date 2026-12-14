import { buildCheckpointClaims, signCheckpoint, type SignedCheckpoint } from "@cedulon/checkpoint";
import { pemSigner } from "@cedulon/cose";
import {
  RECEIPT_CLAIM,
  counterSign,
  presentBlindedReceipt,
  receiptHash,
  signBlindedReceipt,
  signReceipt,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type RailSettlement } from "@cedulon/x402-adapter";
import { TEST_HASH } from "../hash-fixtures.ts";
import { ed25519Pair } from "../pq-fixtures.ts";
import { AUD, T0, asSigned, disclosureKey } from "./blinded-present.ts";

export const MATRIX_SHAPES = [
  "visible",
  "one-hidden-amount",
  "two-hidden-amount",
  "hidden-currency",
  "aborted-hidden-amount",
  "hidden-payee-countersign",
] as const;

export const MATRIX_KINDS = ["classic", "blinded", "mixed"] as const;
export const MATRIX_APIS = ["audit", "auditWindows"] as const;

export type MatrixShape = (typeof MATRIX_SHAPES)[number];
export type MatrixKind = (typeof MATRIX_KINDS)[number];
export type MatrixApi = (typeof MATRIX_APIS)[number];
export type ReadMap = Record<string, number>;

export type MatrixCase = {
  kind: MatrixKind;
  shape: MatrixShape;
  issuerPublicKeyPem: string;
  audience?: string;
  payeeTrust?: Record<string, string>;
  receipts: SignedReceipt[];
  checkpoint: SignedCheckpoint;
  extract: unknown;
  trust: {
    publicKeyPem: string;
    accountId: string;
    railId: string;
    windowStartMs: number;
    windowEndMs: number;
  };
};

export type MatrixMaterial = {
  issuerPublicKeyPem: string;
  cases: MatrixCase[];
};

const WINDOW_END = T0 + 10_000;

function spend(over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims {
  return {
    payer: "payer-1",
    payee: "payee-1",
    amount: "10",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-matrix",
    timestampMs: T0 + 1_000,
    nonce: "n-matrix--------",
    prevReceiptHash: null,
    outcome: "settled",
    ...over,
  };
}

function claimName(label: number): string {
  const found = (Object.keys(RECEIPT_CLAIM) as Array<keyof typeof RECEIPT_CLAIM>).find(
    (name) => RECEIPT_CLAIM[name] === label,
  );
  if (found === undefined) throw new Error("disclosure-shape");
  return found;
}

function omitClaim(receipt: SignedReceipt, field: string): SignedReceipt {
  const claims = { ...receipt.claims } as Record<string, unknown>;
  delete claims[field];
  return { ...receipt, claims: claims as SignedReceipt["claims"] };
}

export function wrapReceipts(
  receipts: readonly SignedReceipt[],
  outcomeLimit?: number,
): { receipts: SignedReceipt[]; reads: () => ReadMap } {
  const reads: ReadMap = {};
  const bump = (key: string): number => {
    reads[key] = (reads[key] ?? 0) + 1;
    return reads[key]!;
  };
  const wrapped = receipts.map((receipt, index) => {
    const claimsProxy = new Proxy(receipt.claims, {
      get(target, prop, receiver) {
        if (typeof prop === "string") {
          const n = bump(`${index}.claims.${prop}`);
          if (prop === "outcome" && index === 0 && outcomeLimit !== undefined && n > outcomeLimit) {
            throw new Error("outcome-read");
          }
        }
        return Reflect.get(target, prop, receiver);
      },
    });
    return new Proxy(receipt, {
      get(target, prop, receiver) {
        if (prop === "claims") {
          bump(`${index}.claims`);
          return claimsProxy;
        }
        if (typeof prop === "string") bump(`${index}.${prop}`);
        return Reflect.get(target, prop, receiver);
      },
    }) as SignedReceipt;
  });
  return { receipts: wrapped, reads: () => sortedReads(reads) };
}

export function sortedReads(reads: ReadMap): ReadMap {
  const out: ReadMap = {};
  for (const key of Object.keys(reads).sort()) out[key] = reads[key]!;
  return out;
}

export function caseId(kind: MatrixKind, shape: MatrixShape): string {
  return `${kind}/${shape}`;
}

export function rowId(kind: MatrixKind, shape: MatrixShape, api: MatrixApi, outcomeThrow = false): string {
  return `${caseId(kind, shape)}/${api}${outcomeThrow ? "/outcome-throw" : ""}`;
}

export function inputFor(row: MatrixCase, api: MatrixApi, receipts: readonly SignedReceipt[]): object {
  const issuerTrust = { publicKeyPem: row.issuerPublicKeyPem };
  if (api === "audit") {
    return {
      receipts,
      checkpoints: [row.checkpoint],
      extract: row.extract,
      trust: row.trust,
      issuerTrust,
      ...(row.audience !== undefined ? { presentationAudience: row.audience } : {}),
      ...(row.payeeTrust !== undefined ? { payeeTrust: row.payeeTrust } : {}),
    };
  }
  return {
    issuerTrust,
    trust: row.trust,
    ...(row.audience !== undefined ? { presentationAudience: row.audience } : {}),
    ...(row.payeeTrust !== undefined ? { payeeTrust: row.payeeTrust } : {}),
    windows: [{ receipts, checkpoints: [row.checkpoint], extract: row.extract }],
  };
}

export function buildMatrixMaterial(): { issuerPublicKeyPem: string; cases: MatrixCase[] } {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  const payee = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const holderSigner = pemSigner(holder.privateKeyPem, holder.publicKeyPem);
  const cases: MatrixCase[] = [];
  const specs: Array<{ kind: MatrixKind; shape: MatrixShape }> = [];
  for (const kind of MATRIX_KINDS) {
    for (const shape of MATRIX_SHAPES) {
      if (kind === "mixed" && shape !== "one-hidden-amount") continue;
      specs.push({ kind, shape });
    }
  }
  for (const spec of specs) {
    cases.push(buildCase(spec.kind, spec.shape, issuer, holder, payee, issuerSigner, holderSigner));
  }
  return {
    issuerPublicKeyPem: issuer.publicKeyPem,
    cases: JSON.parse(JSON.stringify(cases)) as MatrixCase[],
  };
}

function buildCase(
  kind: MatrixKind,
  shape: MatrixShape,
  issuer: { publicKeyPem: string; privateKeyPem: string },
  holder: { publicKeyPem: string; privateKeyPem: string },
  payee: { publicKeyPem: string; privateKeyPem: string },
  issuerSigner: ReturnType<typeof pemSigner>,
  holderSigner: ReturnType<typeof pemSigner>,
): MatrixCase {
  const blinded = kind === "blinded" || kind === "mixed";
  const slots = slotsFor(kind, shape);
  const issued: SignedReceipt[] = [];
  const presented: SignedReceipt[] = [];
  let prev: string | null = null;
  slots.forEach((slot, index) => {
    const nonce = `n-${kind}-${shape}-${index}`.padEnd(16, "-").slice(0, 24);
    const ref = `ref-${kind}-${shape}-${index}`;
    const body = spend({
      nonce,
      x402PaymentRef: slot.aborted ? null : ref,
      outcome: slot.aborted ? "aborted" : "settled",
      timestampMs: T0 + 1_000 + index,
      prevReceiptHash: prev,
      ...(slot.amount !== undefined ? { amount: slot.amount } : {}),
    });
    const classic = signReceipt(body, issuer.privateKeyPem, issuer.publicKeyPem);
    prev = receiptHash(classic);
    const useBlind = slot.blinded && blinded;
    if (!useBlind) {
      let next = classic;
      if (slot.countersign) {
        next = counterSign(classic, payee.privateKeyPem, payee.publicKeyPem, issuer.publicKeyPem);
      }
      if (slot.hide !== undefined) next = omitClaim(next, slot.hide);
      issued.push(classic);
      presented.push(next);
      return;
    }
    const bundle = signBlindedReceipt(body, issuerSigner, holder.publicKeyPem);
    const hide = slot.hide === undefined ? [] : [slot.hide];
    const shown = bundle.disclosures.filter((item) => !hide.includes(claimName(disclosureKey(item))));
    let presentation = asSigned(
      presentBlindedReceipt(bundle.issued, shown, holderSigner, { aud: AUD }),
      issuer.publicKeyPem,
      body,
    );
    const issuedReceipt = asSigned(bundle.issued, issuer.publicKeyPem, body);
    if (slot.countersign) {
      const signed = counterSign(classic, payee.privateKeyPem, payee.publicKeyPem, issuer.publicKeyPem);
      presentation = {
        ...presentation,
        counterCoseHex: signed.counterCoseHex,
        payeePublicKeyPem: signed.payeePublicKeyPem,
      };
    }
    issued.push(issuedReceipt);
    presented.push(presentation);
  });
  const checkpoint = signCheckpoint(
    buildCheckpointClaims(1, issued, T0, WINDOW_END, null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const rail = generateExtractKeys();
  const settlements: RailSettlement[] = slots.flatMap((slot, index) => {
    if (slot.aborted) return [];
    return [
      {
        ref: `ref-${kind}-${shape}-${index}`,
        amount: "10",
        currency: "USD",
        timestampMs: T0 + 1_000 + index,
        beneficiary: "payee-1",
      },
    ];
  });
  const extract = signRailExtract(
    {
      accountId: "acct-matrix",
      railId: "mock-rail",
      windowStartMs: T0,
      windowEndMs: WINDOW_END,
      settlements: settlements.length > 0 ? settlements : [{ ref: "ref-none", amount: "10", currency: "USD", timestampMs: T0 + 1_000 }],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  const countersign = slots.some((slot) => slot.countersign);
  return {
      kind,
      shape,
      issuerPublicKeyPem: issuer.publicKeyPem,
      ...(blinded ? { audience: AUD } : {}),
      ...(countersign ? { payeeTrust: { "payee-1": payee.publicKeyPem } } : {}),
      receipts: presented,
      checkpoint,
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-matrix",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: WINDOW_END,
      },
  };
}

type Slot = { blinded: boolean; hide?: string; aborted?: boolean; countersign?: boolean; amount?: string };

function slotsFor(kind: MatrixKind, shape: MatrixShape): Slot[] {
  if (kind === "mixed") return [{ blinded: false }, { blinded: true, hide: "amount" }];
  const blinded = kind === "blinded";
  if (shape === "visible") return [{ blinded }];
  if (shape === "one-hidden-amount") return [{ blinded, hide: undefined }, { blinded, hide: "amount" }];
  if (shape === "two-hidden-amount") return [{ blinded, hide: "amount" }, { blinded, hide: "amount" }];
  if (shape === "hidden-currency") return [{ blinded, hide: "currency" }];
  if (shape === "aborted-hidden-amount") return [{ blinded, hide: "amount", aborted: true }];
  return [{ blinded, hide: "payee", countersign: true }];
}
