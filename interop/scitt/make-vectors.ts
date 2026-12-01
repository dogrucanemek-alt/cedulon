/**
 * Write interop/scitt/v1, manifest.json, and SHA256SUMS once.
 * tests/scitt-envelope.test.ts reads that output and does not run this file.
 *
 * Keys are fresh Ed25519 for the process. Only the public PEM files are
 * written. Run after `npm run build:packages`:
 * node --experimental-strip-types interop/scitt/make-vectors.ts
 */
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  buildCheckpointClaims,
  checkpointFromCbor,
  signCheckpoint,
  verifyCheckpointUnderPin,
  type CheckpointClaims,
} from "@cedulon/checkpoint";
import {
  COSE_ALG_ED25519,
  CTY_CHECKPOINT,
  asArray,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  isCborMap,
  mapGet,
  pemSigner,
  type Signer,
} from "@cedulon/cose";

import {
  ALG_NAME_ED25519,
  BAD_RECEIPT_SIGNATURE,
  BAD_STATEMENT_SIGNATURE,
  STATEMENT_LEAF_INDEX,
  TAMPERED_INCLUSION_PATH,
  TEST_ISS,
  TREE_SIZE,
  UNSUPPORTED_VDS,
  buildSignedStatement,
  issueReceipt,
  leafEntryHex,
  logLeafEntries,
  merkleOverEntries,
  openTaggedSign1,
  testSubject,
  verifyReceipt,
  verifySignedStatement,
} from "./envelope.ts";

export const CHECKPOINT_EPOCH = 1;
export const CHECKPOINT_START_MS = 0;
/** One day, in milliseconds, after CHECKPOINT_START_MS. */
export const CHECKPOINT_END_MS = 86_400_000;

export const VECTOR_IDS = [
  "valid-ed25519",
  "fail-tampered-path",
  "fail-unsupported-vds",
  "fail-bad-statement-sig",
  "fail-bad-receipt-sig",
  "valid-outer-inner-checkpoint-wrong-key",
] as const;

export type VectorId = (typeof VECTOR_IDS)[number];

/**
 * Empty receipt list, so receiptCount is 0, chainHeadHash is null, and
 * totals is {}. prevCheckpointHash is null (no previous checkpoint).
 */
export function fixedCheckpointClaims(): CheckpointClaims {
  return buildCheckpointClaims(CHECKPOINT_EPOCH, [], CHECKPOINT_START_MS, CHECKPOINT_END_MS, null);
}

const DESCRIPTIONS: Record<VectorId, string> = {
  "valid-ed25519":
    "Ed25519 Signed Statement over a bare Cedulon checkpoint, plus an RFC9162_SHA256 receipt. The statement, the receipt, and the inner checkpoint all verify.",
  "fail-tampered-path":
    "The first byte of the first audit-path node is flipped after the receipt is signed. The statement is unchanged. The receipt does not verify.",
  "fail-unsupported-vds":
    "The receipt's protected vds (label 395) is 2, not 1. The statement and the inclusion proof are otherwise unchanged.",
  "fail-bad-statement-sig":
    "The last byte of the Signed Statement is flipped. The receipt is minted over the digest of those bytes and verifies.",
  "fail-bad-receipt-sig":
    "The receipt is signed by a key other than the log key in log-key.pub. The statement and the inclusion path are unchanged.",
  "valid-outer-inner-checkpoint-wrong-key":
    "The Signed Statement and the receipt verify. The inner checkpoint was signed by a different key, so it does not verify under the issuer key.",
};

type Keys = { publicKeyPem: string; signer: Signer };

type Expected = {
  description: string;
  payload_sha256: string;
  protected_header: {
    statement: {
      alg: string;
      alg_code: number;
      content_type: string;
      cwt_claims_label: number;
      issuer: string;
      subject: string;
    };
    receipt: {
      alg: string;
      alg_code: number;
      vds_label: number;
      vds: number;
    };
  };
  leaf_entry: string;
  leaf_index: number;
  tree_size: number;
  inclusion_path: string[];
  reconstructed_root: string | null;
  statement_signature_valid: boolean;
  receipt_valid: boolean;
  result: "VALID" | "INVALID";
  failure_code?: string;
  cedulon_inner_checkpoint: { verifies_under_issuer_key: boolean };
};

type Built = {
  id: VectorId;
  statement: Uint8Array;
  payload: Uint8Array;
  receipt: Uint8Array;
  expected: Expected;
  failureCode?: string;
};

function freshKey(): Keys {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  if (typeof publicKeyPem !== "string" || typeof privateKeyPem !== "string") {
    throw new Error("ed25519-pem");
  }
  return { publicKeyPem, signer: pemSigner(privateKeyPem, publicKeyPem) };
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function flipLastByte(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes);
  out[out.length - 1]! ^= 0x01;
  return out;
}

function withTag18(body: Uint8Array): Uint8Array {
  const out = new Uint8Array(body.length + 1);
  out[0] = 0xd2;
  out.set(body, 1);
  return out;
}

/** Flip one byte of the first audit node. Protected header and signature stay as they were. */
function flipFirstAuditByte(receipt: Uint8Array): Uint8Array {
  const opened = openTaggedSign1(receipt);
  if (!opened.ok) throw new Error(opened.code);
  const vdp = mapGet(opened.message.unprotected, 396);
  if (vdp === undefined || !isCborMap(vdp)) throw new Error("vdp");
  const proofs = mapGet(vdp, -1);
  if (!Array.isArray(proofs) || !(proofs[0] instanceof Uint8Array)) throw new Error("proofs");
  const proof = asArray(decodeCbor(proofs[0]));
  const path = asArray(proof[2]);
  if (!(path[0] instanceof Uint8Array)) throw new Error("audit-node");
  const node = new Uint8Array(path[0]);
  node[0] ^= 0x01;
  const inclusion = encodeCbor([proof[0], proof[1], [node, ...path.slice(1)]]);
  const unprotected = cborMap([[396, cborMap([[-1, [inclusion]]])]]);
  const beforeProtected = Buffer.from(opened.message.protectedHeaderBytes);
  const beforeSignature = Buffer.from(opened.message.signature);
  const out = withTag18(
    encodeCbor([
      opened.message.protectedHeaderBytes,
      unprotected,
      opened.message.payload,
      opened.message.signature,
    ]),
  );
  const again = openTaggedSign1(out);
  if (!again.ok) throw new Error(again.code);
  if (!Buffer.from(again.message.protectedHeaderBytes).equals(beforeProtected)) throw new Error("protected-changed");
  if (!Buffer.from(again.message.signature).equals(beforeSignature)) throw new Error("signature-changed");
  return out;
}

function committedPath(receipt: Uint8Array): string[] {
  const opened = openTaggedSign1(receipt);
  if (!opened.ok) throw new Error(opened.code);
  const vdp = mapGet(opened.message.unprotected, 396);
  if (vdp === undefined || !isCborMap(vdp)) throw new Error("vdp");
  const proofs = mapGet(vdp, -1);
  if (!Array.isArray(proofs) || !(proofs[0] instanceof Uint8Array)) throw new Error("proofs");
  const proof = asArray(decodeCbor(proofs[0]));
  const path = asArray(proof[2]);
  return path.map((node) => {
    if (!(node instanceof Uint8Array)) throw new Error("audit-node");
    return Buffer.from(node).toString("hex");
  });
}

function innerVerifies(payload: Uint8Array, issuerPem: string): boolean {
  const msg = decodeCoseSign1(payload);
  const claims = checkpointFromCbor(msg.payload);
  return verifyCheckpointUnderPin(
    {
      claims,
      publicKeyPem: issuerPem,
      encoding: "cose",
      coseHex: Buffer.from(payload).toString("hex"),
    },
    issuerPem,
  );
}

function failureFor(id: VectorId): string | undefined {
  if (id === "fail-tampered-path") return TAMPERED_INCLUSION_PATH;
  if (id === "fail-unsupported-vds") return UNSUPPORTED_VDS;
  if (id === "fail-bad-statement-sig") return BAD_STATEMENT_SIGNATURE;
  if (id === "fail-bad-receipt-sig") return BAD_RECEIPT_SIGNATURE;
  return undefined;
}

function buildOne(id: VectorId, issuer: Keys, log: Keys, wrong: Keys): Built {
  const claims = fixedCheckpointClaims();
  const checkpointSigner = id === "valid-outer-inner-checkpoint-wrong-key" ? wrong.signer : issuer.signer;
  const signed = signCheckpoint(claims, checkpointSigner);
  const payload = Uint8Array.from(Buffer.from(signed.coseHex, "hex"));

  let statement = buildSignedStatement({
    payload,
    iss: TEST_ISS,
    sub: testSubject(id),
    signer: issuer.signer,
  });
  if (id === "fail-bad-statement-sig") statement = flipLastByte(statement);

  const entries = logLeafEntries(id, statement);
  const honest = merkleOverEntries(entries);
  let receipt = issueReceipt({
    leafEntries: entries,
    leafIndex: STATEMENT_LEAF_INDEX,
    logSigner: id === "fail-bad-receipt-sig" ? wrong.signer : log.signer,
    iss: TEST_ISS,
    sub: testSubject(id),
    vds: id === "fail-unsupported-vds" ? 2 : 1,
  });
  if (id === "fail-tampered-path") receipt = flipFirstAuditByte(receipt);

  const path = committedPath(receipt);
  if (id === "fail-tampered-path") {
    if (path[0] === honest.proof.siblings[0]) throw new Error(`${id}: audit byte did not change`);
    if (path.slice(1).join(",") !== honest.proof.siblings.slice(1).join(",")) {
      throw new Error(`${id}: only the first audit node may change`);
    }
  } else if (path.join(",") !== honest.proof.siblings.join(",")) {
    throw new Error(`${id}: committed path is not the proof that was signed`);
  }

  const statementValid = id !== "fail-bad-statement-sig";
  const receiptValid =
    id === "valid-ed25519" || id === "fail-bad-statement-sig" || id === "valid-outer-inner-checkpoint-wrong-key";
  const failureCode = failureFor(id);
  const innerOk = id !== "valid-outer-inner-checkpoint-wrong-key";
  const result: Expected["result"] = statementValid && receiptValid ? "VALID" : "INVALID";

  const statementResult = verifySignedStatement(statement, issuer.publicKeyPem);
  if (statementResult.ok !== statementValid) {
    throw new Error(`${id}: statement verdict ${statementResult.code ?? "ok"}`);
  }
  if (!statementValid && statementResult.code !== BAD_STATEMENT_SIGNATURE) {
    throw new Error(`${id}: statement code ${statementResult.code}`);
  }
  if (statementResult.iss !== TEST_ISS || statementResult.sub !== testSubject(id)) {
    throw new Error(`${id}: statement iss/sub`);
  }
  if (statementResult.contentType !== CTY_CHECKPOINT) throw new Error(`${id}: content type`);
  if (!statementResult.payload || !Buffer.from(statementResult.payload).equals(Buffer.from(payload))) {
    throw new Error(`${id}: statement payload`);
  }

  const leaf = leafEntryHex(statement);
  const receiptResult = verifyReceipt(receipt, leaf, log.publicKeyPem);
  if (receiptResult.ok !== receiptValid) throw new Error(`${id}: receipt verdict ${receiptResult.code ?? "ok"}`);
  if (!receiptValid && receiptResult.code !== failureCode) throw new Error(`${id}: receipt code ${receiptResult.code}`);
  if (receiptValid && receiptResult.root !== honest.rootHex) throw new Error(`${id}: root`);
  if (receiptValid && (receiptResult.treeSize !== TREE_SIZE || receiptResult.leafIndex !== STATEMENT_LEAF_INDEX)) {
    throw new Error(`${id}: tree position`);
  }
  if (!receiptValid && receiptResult.root !== undefined) throw new Error(`${id}: root was returned for a rejected receipt`);
  if (innerVerifies(payload, issuer.publicKeyPem) !== innerOk) throw new Error(`${id}: inner checkpoint`);

  const expected: Expected = {
    description: DESCRIPTIONS[id],
    payload_sha256: sha256Hex(payload),
    protected_header: {
      statement: {
        alg: ALG_NAME_ED25519,
        alg_code: COSE_ALG_ED25519,
        content_type: CTY_CHECKPOINT,
        cwt_claims_label: 15,
        issuer: TEST_ISS,
        subject: testSubject(id),
      },
      receipt: {
        alg: ALG_NAME_ED25519,
        alg_code: COSE_ALG_ED25519,
        vds_label: 395,
        vds: id === "fail-unsupported-vds" ? 2 : 1,
      },
    },
    leaf_entry: leaf,
    leaf_index: STATEMENT_LEAF_INDEX,
    tree_size: TREE_SIZE,
    inclusion_path: path,
    reconstructed_root: receiptValid ? honest.rootHex : null,
    statement_signature_valid: statementValid,
    receipt_valid: receiptValid,
    result,
    ...(failureCode !== undefined ? { failure_code: failureCode } : {}),
    cedulon_inner_checkpoint: { verifies_under_issuer_key: innerOk },
  };
  return { id, statement, payload, receipt, expected, failureCode };
}

function pemText(pem: string): string {
  return pem.endsWith("\n") ? pem : `${pem}\n`;
}

function listFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(path));
    else out.push(path);
  }
  return out;
}

export function main(): void {
  const scittDir = dirname(fileURLToPath(import.meta.url));
  const issuer = freshKey();
  const log = freshKey();
  const wrong = freshKey();
  const built = VECTOR_IDS.map((id) => buildOne(id, issuer, log, wrong));

  for (const vector of built) {
    const dir = join(scittDir, "v1", vector.id);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "statement.cose"), vector.statement);
    writeFileSync(join(dir, "payload.bin"), vector.payload);
    writeFileSync(join(dir, "receipt.cose"), vector.receipt);
    writeFileSync(join(dir, "issuer-key.pub"), pemText(issuer.publicKeyPem));
    writeFileSync(join(dir, "log-key.pub"), pemText(log.publicKeyPem));
    writeFileSync(join(dir, "expected.json"), `${JSON.stringify(vector.expected, null, 2)}\n`);
  }

  const manifest = {
    version: "v1",
    stability: "append-only",
    provenance: {
      generator: "interop/scitt/make-vectors.ts",
      base_commit: "7db5f99",
      note: "One run creates fresh TEST-ONLY Ed25519 keys and writes only the public halves. Private keys are not stored. Running the generator again replaces the bytes.",
    },
    leaf_entry_definition:
      "SHA-256 digest of the complete Signed Statement (COSE_Sign1) bytes, hex-encoded",
    tree_construction:
      "tree_size=8; statement digest at leaf_index=2; filler leaf i = SHA-256('cedulon scitt test vectors v1 :: <vector-id> :: filler leaf <i>'); leaves in index order; RFC 9162 SHA-256 tree",
    vectors: built.map((vector) => {
      return {
        id: vector.id,
        dir: `v1/${vector.id}`,
        description: vector.expected.description,
        expected_result: vector.expected.result,
        ...(vector.failureCode !== undefined ? { failure_code: vector.failureCode } : {}),
        expected: vector.expected,
      };
    }),
  };
  writeFileSync(join(scittDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);

  const sums = listFiles(join(scittDir, "v1"))
    .map((path) => relative(scittDir, path).replaceAll("\\", "/"))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((rel) => `${sha256Hex(readFileSync(join(scittDir, rel)))}  ${rel}`)
    .join("\n");
  writeFileSync(join(scittDir, "SHA256SUMS"), `${sums}\n`);
}

function invokedDirectly(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  if (import.meta.url === pathToFileURL(resolve(entry)).href) return true;
  return entry.replaceAll("\\", "/").endsWith("interop/scitt/make-vectors.ts");
}

if (invokedDirectly()) main();
