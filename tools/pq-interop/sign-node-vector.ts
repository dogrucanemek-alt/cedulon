/**
 * One-shot Node vectors. The ML-DSA signatures are hedged, so a second run
 * would not reproduce the bytes: a vector that is already there is left in
 * place. Private keys are not stored.
 *
 * v1: the Node hybrid receipt and its pins, with keys generated here.
 * v2: each record's `node-positive.json`, the record of its `positive.json`
 * signed again by the Node reference with the pairs of the record's own
 * signers (derived from the v2 seed labels) and `expected` null, for
 * `v2-expected.ts` to write. The v2
 * directory is the argument, `interop/pq/v2` by default; run it after
 * `generate -set v2`.
 *
 *   node --experimental-strip-types tools/pq-interop/sign-node-vector.ts [v2 directory]
 */
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MemoryTransparencyService } from "@cedulon/checkpoint";
import { signHybridDecisionRecord, type DecisionRecordClaims } from "@cedulon/core";
import { pemPqSigner, pemSigner } from "@cedulon/cose";
import { signHybridEffectExtract, type EffectExtractClaims } from "@cedulon/effect-extract";
import { signHybridManifest, type TradeManifestBody } from "@cedulon/manifest";
import {
  counterSignHybrid,
  presentHybridBlindedReceipt,
  signDisclosureRecord,
  signErasureRecord,
  signHybridDisputeOpening,
  signHybridHolderBlindedReceipt,
  signHybridReceipt,
  signHybridRecipientRetention,
  type DisclosureClaims,
  type DisputeOpeningClaims,
  type ErasureClaims,
  type RetentionClaims,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { signHybridRailExtract, type RailExtractBody } from "@cedulon/x402-adapter";
import { formatVectorJson, nodeClassicOf, readVectorFile, signerKeys, V2_NODE_RECORDS, type V2Signer } from "../../tests/pq-v2-vectors.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
if (process.argv.length > 3) {
  console.error("usage: sign-node-vector.ts [v2 directory]");
  process.exit(2);
}
const v2Dir = process.argv[2] ?? join(root, "interop", "pq", "v2");

function signV1(): void {
  const dir = join(root, "interop", "pq", "v1");
  const receiptPath = join(dir, "node-hybrid-receipt.json");
  const pinsPath = join(dir, "node-pins.json");
  const provenancePath = join(dir, "PROVENANCE.md");

  if (existsSync(receiptPath) || existsSync(pinsPath)) {
    console.log("node vector already present; leaving the hedged signature in place");
    return;
  }

  const ed = generateKeyPairSync("ed25519");
  const generate = generateKeyPairSync as unknown as (
    type: "ml-dsa-87",
  ) => { publicKey: KeyObject; privateKey: KeyObject };
  const pq = generate("ml-dsa-87");
  const edPem = ed.publicKey.export({ type: "spki", format: "pem" }).toString();
  const pqPem = pq.publicKey.export({ type: "spki", format: "pem" }).toString();
  const claims: SpendReceiptClaims = {
    payer: "payer-node-pq-v1",
    payee: "payee-node-pq-v1",
    amount: "2",
    currency: "EUR",
    policyHash: createHash("sha256").update("cedulon-pq-v1 node policy").digest("hex"),
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "rail-node-pq-v1",
    timestampMs: 1_700_000_001_000,
    nonce: "node-pq-v1-nonce",
    prevReceiptHash: null,
    outcome: "settled",
  };
  const hybrid = signHybridReceipt(
    claims,
    pemSigner(ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString(), edPem),
    pemPqSigner(pq.privateKey.export({ type: "pkcs8", format: "pem" }).toString(), pqPem),
  );
  writeFileSync(receiptPath, `${JSON.stringify(hybrid, null, 2)}\n`);
  writeFileSync(pinsPath, `${JSON.stringify({ ed25519SpkiPem: edPem, mlDsa87SpkiPem: pqPem }, null, 2)}\n`);

  const marker = "## Node vector";
  const provenance = readFileSync(provenancePath, "utf8").replace(/\r\n/g, "\n");
  if (!provenance.includes(marker)) {
    const section = [
      "",
      marker,
      "",
      `- Node ${process.version}`,
      `- OpenSSL ${process.versions.openssl}`,
      "- command: `node --experimental-strip-types tools/pq-interop/sign-node-vector.ts`",
      "- files: `node-hybrid-receipt.json`, `node-pins.json`",
      "- The ML-DSA-87 signature is hedged. Re-running this command does not reproduce it.",
      "",
    ].join("\n");
    writeFileSync(provenancePath, provenance.endsWith("\n") ? provenance + section : `${provenance}\n${section}`);
  }

  const classicBytes = Buffer.byteLength(JSON.stringify(hybrid.receipt), "utf8");
  const hybridBytes = Buffer.byteLength(JSON.stringify(hybrid), "utf8");
  const pqBytes = hybrid.pqCoseHex.length / 2;
  console.log(JSON.stringify({
    node: process.version,
    openssl: process.versions.openssl,
    classicJsonUtf8: classicBytes,
    hybridJsonUtf8: hybridBytes,
    pqCoseBytes: pqBytes,
    pqCoseHexChars: hybrid.pqCoseHex.length,
  }));
}

type Json = Record<string, unknown>;
type Pair = [ReturnType<typeof pemSigner>, ReturnType<typeof pemPqSigner>];

/** What a Node signer reads: the record of `<record>/positive.json`, its classic half, its file, and the v2 directory. */
type NodeSource = { readonly record: Json; readonly classic: Json; readonly file: Json; readonly dir: string };

/** The named v2 signer's pair, derived from its seed labels. */
function v2Pair(signer: V2Signer): Pair {
  const keys = signerKeys(signer);
  return [pemSigner(keys.ed.privateKeyPem, keys.ed.publicKeyPem), pemPqSigner(keys.ml.privateKeyPem, keys.ml.publicKeyPem)];
}

/** The claims of a classic half, signed again by the record's own signer. */
function resign(sign: (claims: unknown, ...pair: Pair) => unknown, signer: V2Signer, member = "claims") {
  return (src: NodeSource) => sign(src.classic[member], ...v2Pair(signer));
}

/** The claims of the credential the Go generator issues in `blinded-holder/positive.json`. */
const HOLDER_CLAIMS = Object.freeze({
  payer: "cedulon-pq-v2 payer",
  payee: "cedulon-pq-v2 payee",
  amount: "2",
  currency: "EUR",
  policyHash: createHash("sha256").update("cedulon-pq-v2 policy").digest("hex"),
  manifestHash: null,
  noManifest: true,
  x402PaymentRef: "cedulon-pq-v2 rail ref",
  timestampMs: 1_767_225_600_000,
  nonce: "cedulon-pq-v2 holder nonce",
  prevReceiptHash: null,
  outcome: "settled",
});

/** The claims the positive presentation discloses, in the order signBlinded makes their disclosures. */
const HOLDER_REDACTABLE = Object.freeze(["payer", "payee", "amount", "currency", "x402PaymentRef"]);
const HOLDER_REVEALED = Object.freeze(["amount", "currency"]);

/**
 * The record of `<record>/positive.json` signed again by the Node reference,
 * with its own signers as V2_NODE_RECORDS names them, the pair its positive
 * file pins: the same claims (the manifest and the extracts: the same body).
 * The countersignature covers the same issuer receipt, the witness envelope
 * the same statement (the countersign file's issuer receipt), and the holder
 * presentation a credential with the same claims and holder keys.
 */
const V2_NODE_SIGNERS: Readonly<Record<string, (src: NodeSource) => unknown>> = Object.freeze({
  "erasure-record": resign((claims, ...pair) => signErasureRecord(claims as ErasureClaims, ...pair), "issuer"),
  "disclosure-record": resign((claims, ...pair) => signDisclosureRecord(claims as DisclosureClaims, ...pair), "issuer"),
  "dispute-opening": resign((claims, ...pair) => signHybridDisputeOpening(claims as DisputeOpeningClaims, ...pair), "issuer"),
  "recipient-retention": resign((claims, ...pair) => signHybridRecipientRetention(claims as RetentionClaims, ...pair), "recipient"),
  "rail-extract": (src: NodeSource) => {
    const keys = signerKeys("rail");
    return signHybridRailExtract(src.classic.body as RailExtractBody, keys.ed.privateKeyPem, keys.ed.publicKeyPem, v2Pair("rail")[1]);
  },
  "effect-extract": (src: NodeSource) => {
    const keys = signerKeys("effect");
    return signHybridEffectExtract(src.classic.body as EffectExtractClaims, keys.ed.privateKeyPem, keys.ed.publicKeyPem, v2Pair("effect")[1]);
  },
  manifest: resign((body, ...pair) => signHybridManifest(body as TradeManifestBody, ...pair), "manifest", "body"),
  "decision-record": resign((claims, ...pair) => signHybridDecisionRecord(claims as DecisionRecordClaims, ...pair), "decider"),
  inclusion: (src: NodeSource) => {
    const countersign = readVectorFile(readFileSync(join(src.dir, "countersign", "positive.json")), "countersign/positive.json");
    const statement = (countersign.evidence.receipt as Json).coseHex as string;
    const keys = signerKeys("witness");
    const log = new MemoryTransparencyService({ publicKeyPem: keys.ed.publicKeyPem, privateKeyPem: keys.ed.privateKeyPem });
    return log.registerHybrid(statement, v2Pair("witness")[1]);
  },
  countersign: (src: NodeSource) => {
    const { counterCoseHex: _c, payeePublicKeyPem: _p, counterPqCoseHex: _q, ...issued } = src.classic;
    return counterSignHybrid(issued as SignedReceipt, ...v2Pair("payee"), signerKeys("issuer").ed.publicKeyPem);
  },
  "blinded-holder": (src: NodeSource) => {
    const holder = signerKeys("holder");
    const signed = signHybridHolderBlindedReceipt(
      HOLDER_CLAIMS,
      v2Pair("issuer")[0],
      { ed25519Spki: holder.ed.publicKeyPem, mlDsa87Spki: holder.ml.publicKeyPem },
      v2Pair("issuer")[1],
    );
    const shown = HOLDER_REVEALED.map((name) => signed.disclosures[HOLDER_REDACTABLE.indexOf(name)]!);
    const aud = ((src.file.input as Json).caller as Json).aud as string;
    const receipt = presentHybridBlindedReceipt(signed.issued, shown, ...v2Pair("holder"), { aud });
    return { hybrid: 1, receipt, pqCoseHex: signed.pqCoseHex };
  },
});

/** Every record of V2_NODE_RECORDS has a Node signer, and every Node signer a row. */
function checkNodeTable(): void {
  const rows = Object.keys(V2_NODE_RECORDS).sort();
  const signers = Object.keys(V2_NODE_SIGNERS).sort();
  if (rows.join("\n") !== signers.join("\n")) throw new Error(`node signers ${signers.join(", ")} differ from the node records ${rows.join(", ")}`);
}

function signV2(dir: string): void {
  checkNodeTable();
  for (const [record, sign] of Object.entries(V2_NODE_SIGNERS)) {
    const row = V2_NODE_RECORDS[record]!;
    const target = join(dir, record, "node-positive.json");
    if (existsSync(target)) {
      console.log(`${record}/node-positive.json already present; leaving the hedged signature in place`);
      continue;
    }
    const positiveBytes = readFileSync(join(dir, record, "positive.json"));
    const positive = readVectorFile(positiveBytes, `${record}/positive.json`);
    const goRecord = positive.evidence[row.evidence] as Json;
    const whole = JSON.parse(positiveBytes.toString("utf8")) as Json;
    const input = whole.input as Json;
    const signed = sign({ record: goRecord, classic: nodeClassicOf(row, goRecord) as Json, file: whole, dir });
    const evidence = { ...(input.evidence as Json), [row.evidence]: signed };
    writeFileSync(target, formatVectorJson({ ...whole, input: { ...input, evidence }, expected: null }));
    console.log(`wrote ${record}/node-positive.json`);
  }
}

signV1();
signV2(v2Dir);
