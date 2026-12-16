/**
 * One-shot Node vectors. The ML-DSA signatures are hedged, so a second run
 * would not reproduce the bytes: a vector that is already there is left in
 * place. Private keys are not stored.
 *
 * v1: the Node hybrid receipt and its pins, with keys generated here.
 * v2: each record's `node-positive.json`, the record of its `positive.json`
 * signed again by the Node reference with the pairs of the record's own
 * signers (derived from the v2 seed labels) and `expected` null, for
 * `v2-expected.ts` to write. Then the SLH-DSA pins, the `checkpoint-slh`
 * files (a hybrid checkpoint signed with the `issuer` pair and its SLH-DSA
 * objects, `expected` null), and their PROVENANCE.md section. The SLH-DSA
 * signatures are hedged too, so each of those files is written only when it
 * is absent; a present pin must equal the one its labels derive. The v2
 * directory is the argument, `interop/pq/v2` by default; run it after
 * `generate -set v2`.
 *
 *   node --experimental-strip-types tools/pq-interop/sign-node-vector.ts [v2 directory]
 */
import { createHash, createPublicKey, generateKeyPairSync, verify, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildCheckpointClaims,
  checkpointHash,
  checkpointToCbor,
  MemoryTransparencyService,
  signCheckpointSlh,
  signHybridCheckpoint,
  type CheckpointClaims,
  type CheckpointSlhSignature,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import { signHybridDecisionRecord, type DecisionRecordClaims } from "@cedulon/core";
import {
  cborMap,
  COSE_ALG_ED25519,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  CTY_CHECKPOINT,
  decodeCoseSign1,
  encodeCbor,
  encodeCoseSign1,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  pemSlhSigner,
  sigStructure,
  signSlhCoseSign1,
  type SlhSigner,
} from "@cedulon/cose";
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
import {
  canonicalJson,
  formatVectorJson,
  nodeClassicOf,
  readVectorFile,
  RECORD_FILES,
  signerKeys,
  slhKeys,
  slhPinValue,
  slhSeedLabel,
  SLH_SEED_PARTS,
  V2_NODE_RECORDS,
  V2_SLH_KEYS,
  type V2Signer,
} from "../../tests/pq-v2-vectors.ts";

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

// ---------------------------------------------------------------------------
// checkpoint-slh: the SLH-DSA signature of a hybrid checkpoint.

const SLH_RECORD = "checkpoint-slh";
const SLH_PAIR = "cedulon-slh-pair";
const SLH_SIG_LEN = 29_792;
const SLH_ISSUER_ID = "cedulon-pq-v2 issuer";
/** The claims of the checkpoint every file carries: epoch 1, no receipts, one minute from 2026-01-01T00:00:00Z. */
const SLH_CLAIMS: CheckpointClaims = buildCheckpointClaims(1, [], 1_767_225_600_000, 1_767_225_660_000, null);

/** Each pin is written when absent; a present pin must have the bytes its labels and PK.root give. */
function writeSlhPins(dir: string): void {
  const pins = join(dir, "pins");
  mkdirSync(pins, { recursive: true });
  for (const key of V2_SLH_KEYS) {
    const target = join(pins, `${key.name}.json`);
    const text = formatVectorJson(slhPinValue(key.name));
    if (existsSync(target)) {
      if (readFileSync(target, "utf8") !== text) throw new Error(`pins/${key.name}.json differs from the key its labels derive`);
      console.log(`pins/${key.name}.json already present`);
      continue;
    }
    writeFileSync(target, text);
    console.log(`wrote pins/${key.name}.json`);
  }
}

const SLH_PROVENANCE_MARKER = "### `checkpoint-slh`";

/** The PROVENANCE.md text for the SLH-DSA keys and the checkpoint-slh files. It names no runtime version: a regeneration compares its bytes. */
function slhProvenanceSection(): string {
  const label = (key: (typeof V2_SLH_KEYS)[number]) => SLH_SEED_PARTS.map((part) => `\`${slhSeedLabel(key.signer, key.set, part)}\``).join(", ");
  return [
    "",
    SLH_PROVENANCE_MARKER,
    "",
    "- signers: `issuer` (the hybrid checkpoint), `other` (the classic octets",
    "  `neg-pair-digest.json` is bound to), and the SLH-DSA keys `issuer-slh-sha2`,",
    "  `issuer-slh-shake`, and `other-slh-sha2`",
    "- seeds: none",
    "- writer: the second command above, after the `node-positive.json` files",
    "- reproducibility: verified, not regenerated. SLH-DSA signing in Node is",
    "  hedged, as ML-DSA-87 signing is, so the command writes only a file that",
    "  is absent, as it writes `node-positive.json`, and a second run does not",
    "  reproduce the bytes. `SHA256SUMS` pins the committed files; a regenerated",
    "  tree is compared with them by verdict.",
    "- SLH-DSA signature: the standard-library runner checks every step of",
    "  these files but the SLH-DSA verification, and exits 3 on",
    "  `positive-sha2.json`, `positive-shake.json`, `neg-signature-sha2.json`,",
    "  and `neg-signature-shake.json`. `tools/pq-interop-slh`, a separate Go",
    "  module that pins and vendors `github.com/cloudflare/circl` v1.6.5, is the",
    "  same runner with that verification (`sign/slhdsa`, pure SLH-DSA, the",
    "  empty context string, over the ToBeSigned octets) and decides those four",
    "  as well. From the repository root it builds offline with",
    "  `GOTOOLCHAIN=local GOPROXY=off go build -C tools/pq-interop-slh -o ../../build/pq-interop-slh .`",
    "  and takes the runner's arguments:",
    "  `build/pq-interop-slh verify -record checkpoint-slh -receipt interop/pq/v2/checkpoint-slh/positive-sha2.json -pins interop/pq/v2/pins`.",
    "",
    "## SLH-DSA keys",
    "",
    "Each SLH-DSA key is derived from three labels, each hashed with SHA-256.",
    "The 96 octets SK.seed, SK.prf, and PK.seed, in that order, are the seed of",
    "`openssl genpkey -algorithm SLH-DSA-SHA2-256s -pkeyopt hexseed:<hex>`",
    "(`SLH-DSA-SHAKE-256s` for `slh-dsa-shake-256s`). The keys are the result",
    "of that derivation with OpenSSL 3.5.9, and the OpenSSL 3.5.8 command line",
    "derives the same three keys. Node cannot compute PK.root, the public root",
    "of key generation, from the seeds, so the writer holds",
    "PK.root (the last 32 octets of the SPKI) and builds the PKCS#8 from the",
    "three seeds and PK.root. The SPKI DER SHA-256 below and an SLH-DSA",
    "signature that verifies under the pinned SPKI check the derivation.",
    "",
    "| Key | Signer | Parameter set | Labels | SPKI DER SHA-256 |",
    "| --- | --- | --- | --- | --- |",
    ...V2_SLH_KEYS.map((key) => `| \`${key.name}\` | \`${key.signer}\` | \`${key.set}\` | ${label(key)} | ${key.spkiSha256} |`),
    "",
    "`pins/<key>.json` holds `slhDsaSpkiPem` and `akpCoseKeyHex`: the AKP",
    "COSE_Key (kty 7, `alg` -65537 or -65538, and `pub`), whose 64-octet `pub`",
    "is the SPKI's last 64 octets.",
    "",
  ].join("\n");
}

/** Appended once, to a PROVENANCE.md that `generate` wrote; a directory without one gets none. */
function writeSlhProvenance(dir: string): void {
  const path = join(dir, "PROVENANCE.md");
  if (!existsSync(path)) {
    console.log("no PROVENANCE.md; the SLH-DSA section is not written");
    return;
  }
  const provenance = readFileSync(path, "utf8");
  if (provenance.includes(SLH_PROVENANCE_MARKER)) {
    console.log("PROVENANCE.md already has the SLH-DSA section");
    return;
  }
  writeFileSync(path, provenance.endsWith("\n") ? provenance + slhProvenanceSection() : `${provenance}\n${slhProvenanceSection()}`);
  console.log("wrote the SLH-DSA section of PROVENANCE.md");
}

function once<T>(make: () => T): () => T {
  let made: { value: T } | null = null;
  return () => (made ??= { value: make() }).value;
}

function hexOf(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/** The SLH-DSA signer of a key of V2_SLH_KEYS, and its public key. */
function slhSignerOf(name: string): { signer: SlhSigner; spkiDer: Buffer; key: KeyObject } {
  const keys = slhKeys(name);
  const key = createPublicKey(keys.publicKeyPem);
  return { signer: pemSlhSigner(keys.privateKeyPem, keys.publicKeyPem), spkiDer: key.export({ type: "spki", format: "der" }), key };
}

/** The protected header `signSlhCoseSign1` writes, with `alg` and the pair's second value given separately. */
function slhHeader(alg: number, pairAlg: number, spkiDer: Buffer, classicOctets: Uint8Array): Uint8Array {
  return encodeCbor(
    cborMap([
      [COSE_HDR_ALG, alg],
      [COSE_HDR_CONTENT_TYPE, CTY_CHECKPOINT],
      [COSE_HDR_KID, new Uint8Array(createHash("sha256").update(spkiDer).digest().subarray(0, 8))],
      [SLH_PAIR, [1, [COSE_ALG_ED25519, pairAlg], new Uint8Array(createHash("sha384").update(classicOctets).digest())]],
    ]),
  );
}

/** An object over this header and payload whose signature verifies under the key, so its only fault is the one the header or payload states. */
function slhObject(header: Uint8Array, payload: Uint8Array, signer: ReturnType<typeof slhSignerOf>): CheckpointSlhSignature {
  const tbs = sigStructure(header, payload);
  const signature = signer.signer.sign(tbs);
  if (!verify(null, Buffer.from(tbs), signer.key, Buffer.from(signature))) throw new Error("the SLH-DSA signature does not verify under its pin");
  return { slh: 1, slhCoseHex: hexOf(encodeCoseSign1({ protectedHeader: header, unprotected: {}, payload, signature })) };
}

/** The signature is the last item: its last octet changed. */
function signatureOctetChanged(obj: CheckpointSlhSignature): CheckpointSlhSignature {
  const hex = obj.slhCoseHex;
  const last = (parseInt(hex.slice(-2), 16) ^ 0x01).toString(16).padStart(2, "0");
  return { slh: 1, slhCoseHex: hex.slice(0, -2) + last };
}

/** The same COSE_Sign1 with the signature's last octet removed: 29,791 octets. */
function signatureShortened(obj: CheckpointSlhSignature): CheckpointSlhSignature {
  const hex = obj.slhCoseHex;
  const at = hex.length - SLH_SIG_LEN * 2 - 6;
  if (hex.slice(at, at + 6) !== "597460") throw new Error("the signature is not the last item of 29,792 octets");
  return { slh: 1, slhCoseHex: `${hex.slice(0, at)}59745f${hex.slice(at + 6, -2)}` };
}

type SlhCase = { readonly slhPins?: readonly string[]; readonly slhRequired?: true; readonly slh: (() => unknown) | null };

/**
 * The fourteen files of section 6 of the SLH-DSA checkpoint design note.
 * Every file carries one hybrid checkpoint, signed with the `issuer` pair.
 * A file already present is read, so that a run that writes only some files
 * keeps them related to the present positive files.
 */
function slhCases(out: string): { readonly checkpoint: () => HybridCheckpoint; readonly cases: Readonly<Record<string, SlhCase>> } {
  const presentEvidence = (name: string): Record<string, unknown> | undefined => {
    const path = join(out, name);
    return existsSync(path) ? (readVectorFile(readFileSync(path), `${SLH_RECORD}/${name}`).evidence as Record<string, unknown>) : undefined;
  };
  const sha2File = presentEvidence("positive-sha2.json");
  const shakeFile = presentEvidence("positive-shake.json");
  const checkpoint = once((): HybridCheckpoint => {
    const found = (sha2File?.checkpoint ?? shakeFile?.checkpoint) as HybridCheckpoint | undefined;
    if (sha2File !== undefined && shakeFile !== undefined && canonicalJson(sha2File.checkpoint) !== canonicalJson(shakeFile.checkpoint)) {
      throw new Error("positive-sha2.json and positive-shake.json carry different checkpoints");
    }
    return found ?? (JSON.parse(JSON.stringify(signHybridCheckpoint(SLH_CLAIMS, ...v2Pair("issuer")))) as HybridCheckpoint);
  });
  const classic = once(() => hexToBytes(checkpoint().checkpoint.coseHex));
  const payload = once(() => decodeCoseSign1(classic()).payload);
  const sha2Key = once(() => slhSignerOf("issuer-slh-sha2"));
  const sha2 = once(() => (sha2File?.slh as CheckpointSlhSignature | undefined) ?? signCheckpointSlh(checkpoint(), sha2Key().signer));
  const shake = once(() => (shakeFile?.slh as CheckpointSlhSignature | undefined) ?? signCheckpointSlh(checkpoint(), slhSignerOf("issuer-slh-shake").signer));
  const SHA2 = ["issuer-slh-sha2"];
  const SHAKE = ["issuer-slh-shake"];
  const cases: Readonly<Record<string, SlhCase>> = Object.freeze({
    "positive-sha2.json": { slhPins: SHA2, slh: sha2 },
    "positive-shake.json": { slhPins: SHAKE, slh: shake },
    "absent.json": { slhPins: SHA2, slh: null },
    // The object is not read without slhPins.
    "unconfigured.json": { slh: () => signatureOctetChanged(sha2()) },
    "neg-required-absent.json": { slhPins: SHA2, slhRequired: true, slh: null },
    "neg-signature-sha2.json": { slhPins: SHA2, slh: () => signatureOctetChanged(sha2()) },
    "neg-signature-shake.json": { slhPins: SHAKE, slh: () => signatureOctetChanged(shake()) },
    "neg-wrong-key.json": { slhPins: SHA2, slh: () => signCheckpointSlh(checkpoint(), slhSignerOf("other-slh-sha2").signer) },
    // alg -65538, and the pair names it, under the SHA2 key's kid, signed by the SHA2 key.
    "neg-key-alg.json": { slhPins: SHA2, slh: () => slhObject(slhHeader(-65538, -65538, sha2Key().spkiDer, classic()), payload(), sha2Key()) },
    // The same claims signed by the `other` pair: the same payload, other classic octets.
    "neg-pair-digest.json": {
      slhPins: SHA2,
      slh: () => {
        const another = signHybridCheckpoint(checkpoint().checkpoint.claims, ...v2Pair("other"));
        return { slh: 1, slhCoseHex: hexOf(signSlhCoseSign1(hexToBytes(another.checkpoint.coseHex), sha2Key().signer, CTY_CHECKPOINT)) };
      },
    },
    "neg-pair-value.json": { slhPins: SHA2, slh: () => slhObject(slhHeader(-65537, -65538, sha2Key().spkiDer, classic()), payload(), sha2Key()) },
    // The payload of the next checkpoint, the digest of this one.
    "neg-payload.json": {
      slhPins: SHA2,
      slh: () => {
        const claims = checkpoint().checkpoint.claims;
        const next = buildCheckpointClaims(claims.epoch + 1, [], claims.endMs, claims.endMs + 60_000, checkpointHash(checkpoint().checkpoint));
        return slhObject(slhHeader(-65537, -65537, sha2Key().spkiDer, classic()), checkpointToCbor(next), sha2Key());
      },
    },
    "neg-signature-length.json": { slhPins: SHA2, slh: () => signatureShortened(sha2()) },
    // A key carried in the object, under the name of a pin member.
    "neg-members.json": { slhPins: SHA2, slh: () => ({ ...sha2(), slhDsaSpki: slhPinValue("issuer-slh-sha2").slhDsaSpkiPem }) },
  });
  return { checkpoint, cases };
}

/** Each file of the checkpoint-slh table that is absent, with `expected` null for `v2-expected.ts` to write. */
function signCheckpointSlhFiles(dir: string): void {
  const out = join(dir, SLH_RECORD);
  mkdirSync(out, { recursive: true });
  const { checkpoint, cases } = slhCases(out);
  const names = Object.keys(RECORD_FILES[SLH_RECORD]!).sort();
  if (Object.keys(cases).sort().join("\n") !== names.join("\n")) throw new Error(`the ${SLH_RECORD} cases differ from its files`);
  for (const [name, c] of Object.entries(cases)) {
    const target = join(out, name);
    if (existsSync(target)) {
      console.log(`${SLH_RECORD}/${name} already present; leaving the hedged signature in place`);
      continue;
    }
    const policy: Record<string, unknown> = { issuerId: SLH_ISSUER_ID, pins: ["issuer"] };
    if (c.slhPins !== undefined) policy.slhPins = [...c.slhPins];
    if (c.slhRequired !== undefined) policy.slhRequired = c.slhRequired;
    const evidence: Record<string, unknown> = { checkpoint: checkpoint() };
    if (c.slh !== null) evidence.slh = c.slh();
    const file = { record: SLH_RECORD, verify: "verifyHybridCheckpoint", input: { evidence, caller: { policy } }, expected: null };
    writeFileSync(target, formatVectorJson(file));
    console.log(`wrote ${SLH_RECORD}/${name}`);
  }
}

signV1();
signV2(v2Dir);
writeSlhPins(v2Dir);
signCheckpointSlhFiles(v2Dir);
writeSlhProvenance(v2Dir);
