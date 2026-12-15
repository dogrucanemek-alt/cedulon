/**
 * Blinded receipt with a hybrid holder: claim -71101 (`pq-cnf`) carries the
 * holder's ML-DSA-87 key as an AKP COSE_Key beside an unchanged `cnf`, and the
 * holder PQ half sits beside the KBT's `coseHex`. Each refusal sits beside an
 * accepted presentation of the same credential.
 */
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { audit } from "@cedulon/audit";
import {
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  COSE_HDR_KCWT,
  COSE_HDR_TYP,
  CTY_KBT,
  CTY_RECEIPT,
  KBT_TYP,
  asMap,
  bytesToHex,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  hexToBytes,
  isCborMap,
  kidFromPublicKeyPem,
  mapGet,
  pemPqSigner,
  pqRuntimeAccounting,
  signPqCoseSign1,
  toSpkiDer,
  verifyPqHalf,
  type CborMap,
  type CborVal,
} from "@cedulon/cose";
import * as receipts from "@cedulon/receipts";
import {
  presentBlindedReceipt,
  signHybridBlindedReceipt,
  verifyBlindedReceipt,
  verifyHybridBlindedReceipt,
  verifyHybridBlindedReceiptStructured,
} from "@cedulon/receipts";
import { claims, keys } from "./helpers/blinded-present.ts";
import {
  AUD,
  CWT_CNF,
  PQ_CNF,
  akpCoseKey,
  handBuiltHolder,
  holderAudits,
  holderEvidence,
  pairPolicy,
  payloadEntries,
  rawPublicKey,
  withEntry,
  type Entries,
  type HolderFixture,
} from "./helpers/blinded-holder.ts";
import { mlDsa87Pair, requirePositiveRuntime, sha384, signedPq } from "./pq-fixtures.ts";

const IAT = 1_700_000_000;

/** A credential from `signHybridHolderBlindedReceipt`, presented by `presentHybridBlindedReceipt`. */
function apiHolder(): HolderFixture {
  const k = keys();
  const body = claims();
  const issuerPq = mlDsa87Pair();
  const holderPq = mlDsa87Pair();
  const issuerPqSigner = pemPqSigner(issuerPq.privateKeyPem, issuerPq.publicKeyPem);
  const holderPqSigner = pemPqSigner(holderPq.privateKeyPem, holderPq.publicKeyPem);
  const signed = receipts.signHybridHolderBlindedReceipt(
    body,
    k.issuerSigner,
    { ed25519Spki: k.holder.publicKeyPem, mlDsa87Spki: holderPq.publicKeyPem },
    issuerPqSigner,
  );
  const presented = receipts.presentHybridBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, holderPqSigner, {
    aud: AUD,
    iat: IAT,
  });
  return {
    k,
    body,
    issuerPq,
    issuerPqSigner,
    holderPq,
    holderPqSigner,
    issued: signed.issued,
    disclosures: signed.disclosures,
    pqCoseHex: signed.pqCoseHex,
    kbt: hexToBytes(presented.coseHex),
    holderPqCoseHex: presented.holderPqCoseHex,
    policy: pairPolicy("holder-issuer", k.issuer.publicKeyPem, issuerPq.publicKeyPem),
    holderPolicy: pairPolicy("holder-own", k.holder.publicKeyPem, holderPq.publicKeyPem),
  };
}

let shared: HolderFixture | undefined;
function fixture(): HolderFixture {
  shared ??= apiHolder();
  return shared;
}

function verify(evidence: unknown, f: HolderFixture, aud: string = AUD) {
  return receipts.verifyHybridHolderPresentation(evidence, f.policy, aud);
}

function refusal(code: string, detail: string) {
  return { ok: false, code, detail };
}

function kbtPayload(f: HolderFixture): Uint8Array {
  return decodeCoseSign1(f.kbt).payload;
}

function cnfMemberOne(entries: Entries): CborVal {
  const cnf = entries.find(([key]) => key === CWT_CNF)?.[1];
  if (cnf === undefined || !isCborMap(cnf)) throw new Error("cnf");
  const member = mapGet(cnf, 1);
  if (member === undefined) throw new Error("cnf-member");
  return member;
}

function headerOf(cose: Uint8Array): CborMap {
  return asMap(decodeCbor(decodeCoseSign1(cose).protectedHeader));
}

describe("hybrid holder key: issuing and presenting", () => {
  it("exports signHybridHolderBlindedReceipt, presentHybridBlindedReceipt and verifyHybridHolderPresentation", () => {
    assert.equal(typeof receipts.signHybridHolderBlindedReceipt, "function");
    assert.equal(typeof receipts.presentHybridBlindedReceipt, "function");
    assert.equal(typeof receipts.verifyHybridHolderPresentation, "function");
  });

  it("issues claim -71101 as an AKP ML-DSA-87 COSE_Key and keeps cnf to member 1", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const payload = asMap(decodeCbor(decodeCoseSign1(f.issued).payload));
    const cnf = mapGet(payload, CWT_CNF);
    assert.ok(cnf !== undefined && isCborMap(cnf));
    assert.deepEqual(
      cnf.$map.map(([key]) => key),
      [1],
    );
    const edKey = asMap(mapGet(cnf, 1)!);
    assert.equal(mapGet(edKey, 1), 1);
    assert.equal(mapGet(edKey, -1), 6);
    assert.deepEqual(mapGet(edKey, -2), rawPublicKey(f.k.holder.publicKeyPem, 12));
    const holderDer = toSpkiDer(f.k.holder.publicKeyPem)!;
    assert.equal(mapGet(payload, 2), `cedulon:holder:${createHash("sha256").update(holderDer).digest("hex")}`);
    const pqCnf = mapGet(payload, PQ_CNF);
    assert.ok(pqCnf !== undefined && isCborMap(pqCnf));
    assert.deepEqual(
      pqCnf.$map.map(([key]) => key),
      [1],
    );
    const akp = asMap(mapGet(pqCnf, 1)!);
    assert.equal(akp.$map.length, 3);
    assert.equal(mapGet(akp, 1), 7);
    assert.equal(mapGet(akp, 3), COSE_ALG_ML_DSA_87);
    assert.deepEqual(mapGet(akp, -1), rawPublicKey(f.holderPq.publicKeyPem, 22));
  });

  it("lays out the holder PQ half over the KBT's payload, with its content type and pair digest", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const half = hexToBytes(f.holderPqCoseHex);
    const header = headerOf(half);
    assert.equal(mapGet(header, 1), COSE_ALG_ML_DSA_87);
    assert.equal(mapGet(header, 3), CTY_KBT);
    assert.deepEqual(mapGet(header, 4), kidFromPublicKeyPem(f.holderPq.publicKeyPem));
    assert.equal(mapGet(header, COSE_HDR_TYP), undefined);
    assert.equal(mapGet(header, COSE_HDR_KCWT), undefined);
    assert.deepEqual(mapGet(header, "cedulon-pair"), [1, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(sha384(f.kbt))]);
    assert.deepEqual(decodeCoseSign1(half).payload, kbtPayload(f));
    // The KBT is the one presentBlindedReceipt makes for the same inputs.
    const kbt = presentBlindedReceipt(f.issued, f.disclosures, f.k.holderSigner, { aud: AUD, iat: IAT });
    assert.equal(bytesToHex(kbt), bytesToHex(f.kbt));
  });

  it("refuses a holder whose mlDsa87Spki is not an ML-DSA-87 key, or is not own data, without calling a getter", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const signer = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const sign = (holder: unknown) => () =>
      receipts.signHybridHolderBlindedReceipt(claims(), k.issuerSigner, holder as never, signer);
    assert.throws(sign({ ed25519Spki: k.holder.publicKeyPem, mlDsa87Spki: k.holder.publicKeyPem }), /^Error: holder-key$/);
    let calls = 0;
    const withGetter = { ed25519Spki: k.holder.publicKeyPem };
    Object.defineProperty(withGetter, "mlDsa87Spki", {
      enumerable: true,
      get() {
        calls += 1;
        return pq.publicKeyPem;
      },
    });
    assert.throws(sign(withGetter), /^Error: holder-key$/);
    assert.equal(calls, 0);
    const inherited = Object.create({ ed25519Spki: k.holder.publicKeyPem, mlDsa87Spki: pq.publicKeyPem });
    assert.throws(sign(inherited), /^Error: holder-key$/);
    assert.throws(sign(null), /^Error: holder-key$/);
  });
});

describe("hybrid holder key: verifyHybridHolderPresentation", () => {
  it("accepts a presentation from presentHybridBlindedReceipt under the issuer's pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const evidence: receipts.HybridBlindedPresentation = {
      hybrid: 1,
      receipt: { encoding: "cose", coseHex: bytesToHex(f.kbt), holderPqCoseHex: f.holderPqCoseHex },
      pqCoseHex: f.pqCoseHex,
    };
    assert.deepEqual(verify(evidence, f), { ok: true });
  });

  it("accepts the credential built from 0.23.0 primitives in the compatibility tests", () => {
    if (!requirePositiveRuntime()) return;
    const f = handBuiltHolder();
    assert.deepEqual(verify(holderEvidence(f, f.holderPqCoseHex), f), { ok: true });
  });

  it("refuses a presentation from presentBlindedReceipt, or an empty holderPqCoseHex, as pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const wallet023 = presentBlindedReceipt(f.issued, f.disclosures, f.k.holderSigner, { aud: AUD });
    assert.deepEqual(verify(holderEvidence({ kbt: wallet023, pqCoseHex: f.pqCoseHex }), f), refusal("pq-signature-missing", "pq-absent"));
    assert.deepEqual(verify(holderEvidence(f, ""), f), refusal("pq-signature-missing", "pq-absent"));
  });

  it("refuses a credential without claim -71101 as legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const signed = signHybridBlindedReceipt(f.body, f.k.issuerSigner, f.k.holder.publicKeyPem, f.issuerPqSigner);
    const presented = receipts.presentHybridBlindedReceipt(signed.issued, signed.disclosures, f.k.holderSigner, f.holderPqSigner, {
      aud: AUD,
    });
    const evidence = { hybrid: 1 as const, receipt: presented, pqCoseHex: signed.pqCoseHex };
    assert.deepEqual(verify(evidence, f), refusal("pq-signature-missing", "legacy-object"));
  });

  it("refuses a credential whose ML-DSA-87 key is only a second cnf member as legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = handBuiltHolder((entries, pem) => withEntry(entries, CWT_CNF, cborMap([[1, cnfMemberOne(entries)], [2, akpCoseKey(pem)]])));
    assert.equal(payloadEntries(f.issued).some(([key]) => key === PQ_CNF), false);
    // The classic path reads cnf member 1 and accepts the presentation.
    assert.deepEqual(verifyHybridBlindedReceipt(holderEvidence(f, f.holderPqCoseHex), f.policy, AUD), { ok: true });
    assert.deepEqual(verify(holderEvidence(f, f.holderPqCoseHex), f), refusal("pq-signature-missing", "legacy-object"));
  });

  it("refuses claim -71101 holding an Ed25519 COSE_Key as holder-key", () => {
    if (!requirePositiveRuntime()) return;
    const f = handBuiltHolder((entries) => withEntry(entries, PQ_CNF, cborMap([[1, cnfMemberOne(entries)]])));
    assert.deepEqual(verify(holderEvidence(f, f.holderPqCoseHex), f), refusal("pq-suite-mismatch", "holder-key"));
  });

  it("refuses claim -71101 that is not a map whose only member, 1, is an AKP ML-DSA-87 COSE_Key, as holder-key", () => {
    if (!requirePositiveRuntime()) return;
    const raw = (pem: string) => rawPublicKey(pem, 22);
    const shapes: Array<[string, (pem: string) => CborVal]> = [
      ["the AKP key itself, not inside member 1", (pem) => akpCoseKey(pem)],
      ["a second member beside 1", (pem) => cborMap([[1, akpCoseKey(pem)], [2, akpCoseKey(pem)]])],
      ["member 3 instead of 1", (pem) => cborMap([[3, akpCoseKey(pem)]])],
      ["kty 1", (pem) => cborMap([[1, cborMap([[1, 1], [3, COSE_ALG_ML_DSA_87], [-1, raw(pem)]])]])],
      ["alg -8", (pem) => cborMap([[1, cborMap([[1, 7], [3, COSE_ALG_ED25519], [-1, raw(pem)]])]])],
      ["no alg", (pem) => cborMap([[1, cborMap([[1, 7], [-1, raw(pem)]])]])],
      ["a short pub", (pem) => cborMap([[1, cborMap([[1, 7], [3, COSE_ALG_ML_DSA_87], [-1, raw(pem).subarray(1)]])]])],
      ["pub as text", () => cborMap([[1, cborMap([[1, 7], [3, COSE_ALG_ML_DSA_87], [-1, "key"]])]])],
      ["a kid beside the three members", (pem) => cborMap([[1, cborMap([[1, 7], [2, new Uint8Array(8)], [3, COSE_ALG_ML_DSA_87], [-1, raw(pem)]])]])],
      ["a byte string", (pem) => raw(pem)],
    ];
    for (const [label, value] of shapes) {
      const f = handBuiltHolder((entries, pem) => withEntry(entries, PQ_CNF, value(pem)));
      assert.deepEqual(verify(holderEvidence(f, f.holderPqCoseHex), f), refusal("pq-suite-mismatch", "holder-key"), label);
    }
  });

  it("refuses a holder PQ half signed by another ML-DSA-87 key as issuer-key-mismatch / kid", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const other = mlDsa87Pair();
    const half = signPqCoseSign1(f.kbt, pemPqSigner(other.privateKeyPem, other.publicKeyPem), CTY_KBT);
    assert.deepEqual(verify(holderEvidence(f, bytesToHex(half)), f), refusal("issuer-key-mismatch", "kid"));
  });

  it("refuses a holder PQ half signed by another ML-DSA-87 key under the holder's kid as pq-verify", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const other = mlDsa87Pair();
    const half = signedPq({
      payload: kbtPayload(f),
      pq: pemPqSigner(other.privateKeyPem, other.publicKeyPem),
      classicBytes: f.kbt,
      contentType: CTY_KBT,
      kid: kidFromPublicKeyPem(f.holderPq.publicKeyPem),
    });
    assert.deepEqual(verify(holderEvidence(f, bytesToHex(half)), f), refusal("pq-signature-bad", "pq-verify"));
  });

  it("refuses a holder PQ half signed by a key the presented object names", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const other = mlDsa87Pair();
    const half = signPqCoseSign1(f.kbt, pemPqSigner(other.privateKeyPem, other.publicKeyPem), CTY_KBT);
    const evidence = holderEvidence(f, bytesToHex(half));
    evidence.receipt.holderMlDsa87Spki = other.publicKeyPem;
    evidence.receipt.mlDsa87Spki = other.publicKeyPem;
    assert.deepEqual(verify(evidence, f), refusal("issuer-key-mismatch", "kid"));
  });

  it("refuses a KBT and holder PQ half signed by a pair the presented receipt names as kbt-cnf", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const attacker = keys();
    const attackerPq = mlDsa87Pair();
    const kbt = presentBlindedReceipt(f.issued, f.disclosures, attacker.holderSigner, { aud: AUD, iat: IAT });
    const half = signPqCoseSign1(kbt, pemPqSigner(attackerPq.privateKeyPem, attackerPq.publicKeyPem), CTY_KBT);
    const evidence = holderEvidence({ kbt, pqCoseHex: f.pqCoseHex }, bytesToHex(half));
    evidence.receipt.ed25519Spki = attacker.holder.publicKeyPem;
    evidence.receipt.mlDsa87Spki = attackerPq.publicKeyPem;
    assert.deepEqual(verify(evidence, f), refusal("pq-suite-mismatch", "kbt-cnf"));
  });

  it("refuses a KBT signed by an Ed25519 key the presented receipt names as kbt-cnf", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const attacker = keys();
    const kbt = presentBlindedReceipt(f.issued, f.disclosures, attacker.holderSigner, { aud: AUD, iat: IAT });
    const half = signPqCoseSign1(kbt, f.holderPqSigner, CTY_KBT);
    const evidence = holderEvidence({ kbt, pqCoseHex: f.pqCoseHex }, bytesToHex(half));
    evidence.receipt.ed25519Spki = attacker.holder.publicKeyPem;
    assert.deepEqual(verify(evidence, f), refusal("pq-suite-mismatch", "kbt-cnf"));
  });

  it("refuses a holder PQ half whose payload is not the KBT's as payload", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const later = presentBlindedReceipt(f.issued, f.disclosures, f.k.holderSigner, { aud: AUD, iat: IAT + 1 });
    const half = signPqCoseSign1(later, f.holderPqSigner, CTY_KBT);
    assert.deepEqual(verify(holderEvidence(f, bytesToHex(half)), f), refusal("pq-suite-mismatch", "payload"));
  });

  it("refuses a holder PQ half bound to another KBT with the same payload as pair-digest", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const fewer = presentBlindedReceipt(f.issued, f.disclosures.slice(0, 1), f.k.holderSigner, { aud: AUD, iat: IAT });
    assert.deepEqual(decodeCoseSign1(fewer).payload, kbtPayload(f));
    const half = signPqCoseSign1(fewer, f.holderPqSigner, CTY_KBT);
    assert.deepEqual(verify(holderEvidence(f, bytesToHex(half)), f), refusal("pq-suite-mismatch", "pair-digest"));
  });

  it("refuses a holder PQ half with another content type as content-type", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const half = signedPq({ payload: kbtPayload(f), pq: f.holderPqSigner, classicBytes: f.kbt, contentType: CTY_RECEIPT });
    assert.deepEqual(verify(holderEvidence(f, bytesToHex(half)), f), refusal("pq-suite-mismatch", "content-type"));
  });

  it("refuses typ or kcwt in the holder PQ half as protected-label: the half is not a KBT", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const kcwt = mapGet(headerOf(f.kbt), COSE_HDR_KCWT)!;
    for (const extra of [[COSE_HDR_TYP, KBT_TYP], [COSE_HDR_KCWT, kcwt]] as Array<[CborVal, CborVal]>) {
      const half = signedPq({ payload: kbtPayload(f), pq: f.holderPqSigner, classicBytes: f.kbt, contentType: CTY_KBT, extra: [extra] });
      assert.deepEqual(verify(holderEvidence(f, bytesToHex(half)), f), refusal("pq-suite-mismatch", "protected-label"));
    }
  });

  it("refuses holderPqCoseHex on the wrapper as wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const onWrapper = { ...holderEvidence(f), holderPqCoseHex: f.holderPqCoseHex };
    assert.deepEqual(verify(onWrapper, f), refusal("pq-suite-mismatch", "wrapper-members"));
    const inBoth = { ...holderEvidence(f, f.holderPqCoseHex), holderPqCoseHex: f.holderPqCoseHex };
    assert.deepEqual(verify(inBoth, f), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("refuses an over-long holderPqCoseHex before any signature is verified", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const before = pqRuntimeAccounting();
    const result = verify(holderEvidence(f, "00".repeat(65_536) + "00"), f);
    const after = pqRuntimeAccounting();
    assert.deepEqual(result, refusal("pq-signature-bad", "pq-hex-too-long"));
    assert.equal(after.pqEvidenceVerifyCalls, before.pqEvidenceVerifyCalls);
    assert.equal(after.classicEvidenceVerifyCalls, before.classicEvidenceVerifyCalls);
  });

  it("refuses a holderPqCoseHex that is not a string as pq-hex-type", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    for (const value of [5, null, {}, [f.holderPqCoseHex], hexToBytes(f.holderPqCoseHex)]) {
      const evidence = holderEvidence(f);
      evidence.receipt.holderPqCoseHex = value;
      assert.deepEqual(verify(evidence, f), refusal("pq-signature-bad", "pq-hex-type"));
    }
  });

  it("refuses holderPqCoseHex that is not lowercase hex of even length", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const cases: Array<[string, string]> = [
      [f.holderPqCoseHex.slice(1), "hex-odd"],
      [f.holderPqCoseHex.toUpperCase(), "hex-not-lowercase"],
      ["zz" + f.holderPqCoseHex.slice(2), "hex-not-hex"],
    ];
    for (const [hex, detail] of cases) {
      assert.deepEqual(verify(holderEvidence(f, hex), f), refusal("pq-signature-bad", detail));
    }
  });

  it("refuses a getter or a non-enumerable holderPqCoseHex as presented-object, without calling the getter", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    let calls = 0;
    const withGetter = holderEvidence(f);
    Object.defineProperty(withGetter.receipt, "holderPqCoseHex", {
      enumerable: true,
      get() {
        calls += 1;
        return f.holderPqCoseHex;
      },
    });
    assert.deepEqual(verify(withGetter, f), refusal("pq-suite-mismatch", "presented-object"));
    assert.equal(calls, 0);
    const hidden = holderEvidence(f);
    Object.defineProperty(hidden.receipt, "holderPqCoseHex", { enumerable: false, value: f.holderPqCoseHex });
    assert.deepEqual(verify(hidden, f), refusal("pq-suite-mismatch", "presented-object"));
  });

  it("does not take holderPqCoseHex from a prototype: pq-absent, and no getter is called", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const own = holderEvidence(f);
    const inherited = { ...own, receipt: Object.assign(Object.create({ holderPqCoseHex: f.holderPqCoseHex }), own.receipt) };
    assert.deepEqual(verify(inherited, f), refusal("pq-signature-missing", "pq-absent"));
    let calls = 0;
    Object.defineProperty(Object.prototype, "holderPqCoseHex", {
      configurable: true,
      get() {
        calls += 1;
        return f.holderPqCoseHex;
      },
    });
    try {
      assert.deepEqual(verify(holderEvidence(f), f), refusal("pq-signature-missing", "pq-absent"));
    } finally {
      delete (Object.prototype as Record<string, unknown>).holderPqCoseHex;
    }
    assert.equal(calls, 0);
  });

  it("runs the checks of verifyHybridBlindedReceipt first: another audience is kbt-aud", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const evidence = holderEvidence(f, f.holderPqCoseHex);
    assert.deepEqual(verify(evidence, f, "recipient-2"), refusal("pq-suite-mismatch", "kbt-aud"));
    const absent = receipts.verifyHybridHolderPresentation(evidence, f.policy, undefined as unknown as string);
    assert.deepEqual(absent, refusal("pq-suite-mismatch", "kbt-aud"));
    assert.deepEqual(verifyHybridBlindedReceipt(evidence, f.policy, "recipient-2"), refusal("pq-suite-mismatch", "kbt-aud"));
  });

  it("takes the issuer's pair from the policy argument: another issuer pair is issuer-key-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const other = keys();
    const otherPq = mlDsa87Pair();
    const policy = pairPolicy("other-issuer", other.issuer.publicKeyPem, otherPq.publicKeyPem);
    const result = receipts.verifyHybridHolderPresentation(holderEvidence(f, f.holderPqCoseHex), policy, AUD);
    assert.deepEqual(result, refusal("issuer-key-mismatch", "kid"));
  });

  it("refuses an issued credential with no KBT as missing-kbt", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const evidence = holderEvidence({ kbt: f.issued, pqCoseHex: f.pqCoseHex }, f.holderPqCoseHex);
    assert.deepEqual(verify(evidence, f), refusal("pq-suite-mismatch", "missing-kbt"));
  });

  it("refuses evidence that is not a plain object, or that throws while it is read, by name", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const throwing = new Proxy(holderEvidence(f, f.holderPqCoseHex), {
      ownKeys() {
        throw new Error("hostile");
      },
    });
    for (const evidence of [null, "x", [], throwing]) {
      assert.deepEqual(verify(evidence, f), refusal("pq-suite-mismatch", "presented-object"));
    }
  });
});

describe("hybrid holder key: 0.23.0 results on a credential from signHybridHolderBlindedReceipt", () => {
  it("verifyBlindedReceipt accepts its KBT, and presentBlindedReceipt makes the same KBT", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const result = verifyBlindedReceipt(f.kbt, { aud: AUD, pins: [f.k.issuer.publicKeyPem] });
    assert.equal(result.ok, true);
    if (result.ok) assert.deepEqual(result.claims, f.body);
    const again = presentBlindedReceipt(f.issued, f.disclosures, f.k.holderSigner, { aud: AUD, iat: IAT });
    assert.equal(bytesToHex(again), bytesToHex(f.kbt));
  });

  it("verifyHybridBlindedReceipt accepts the presentation with and without holderPqCoseHex", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    assert.deepEqual(verifyHybridBlindedReceipt(holderEvidence(f), f.policy, AUD), { ok: true });
    assert.deepEqual(verifyHybridBlindedReceipt(holderEvidence(f, f.holderPqCoseHex), f.policy, AUD), { ok: true });
  });

  it("verifyHybridBlindedReceiptStructured gives one result with and without holderPqCoseHex", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const without = verifyHybridBlindedReceiptStructured(holderEvidence(f), f.policy, AUD);
    const beside = verifyHybridBlindedReceiptStructured(holderEvidence(f, f.holderPqCoseHex), f.policy, AUD);
    assert.equal(without.ok && beside.ok, true);
    if (!without.ok || !beside.ok) return;
    assert.deepEqual(beside.claims, without.claims);
    assert.deepEqual([...beside.gaps], [...without.gaps]);
    assert.equal(beside.receiptHash, createHash("sha256").update(f.issued).digest("hex"));
    assert.equal(beside.receiptHash, without.receiptHash);
  });

  it("audit(input) and audit(input, policy) give one report with and without holderPqCoseHex", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const run = holderAudits(f);
    const classic = audit(run.classic());
    assert.equal(classic.ok, true, JSON.stringify(classic.findings));
    assert.deepEqual([classic.findings, classic.warnings], [[], []]);
    assert.equal(JSON.stringify(audit(run.classic(f.holderPqCoseHex))), JSON.stringify(classic));
    const hybrid = audit(run.hybrid(), run.policy);
    assert.equal(hybrid.ok, true, JSON.stringify(hybrid.findings));
    assert.deepEqual([hybrid.findings, hybrid.warnings], [[], []]);
    assert.equal(JSON.stringify(audit(run.hybrid(f.holderPqCoseHex), run.policy)), JSON.stringify(hybrid));
  });

  it("verifyPqHalf on the holder PQ half under the holder's pair still gives protected-label", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const x = { hybrid: 1 as const, receipt: { coseHex: bytesToHex(f.kbt) }, pqCoseHex: f.holderPqCoseHex };
    assert.deepEqual(verifyPqHalf(x, f.holderPolicy, "receipt", CTY_KBT), refusal("pq-suite-mismatch", "protected-label"));
  });
});
