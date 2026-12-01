import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  checkpointFromCbor,
  rfc9162VerifyInclusion,
  verifyCheckpointUnderPin,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { CTY_CHECKPOINT, asArray, decodeCbor, decodeCoseSign1, isCborMap, kidFromPublicKeyPem, mapGet } from "@cedulon/cose";

import {
  ALG_NAME_ED25519,
  STATEMENT_LEAF_INDEX,
  TAMPERED_INCLUSION_PATH,
  TEST_ISS,
  TREE_SIZE,
  UNSUPPORTED_VDS,
  leafEntry,
  logLeafEntries,
  merkleOverEntries,
  openTaggedSign1,
  testSubject,
  verifyReceipt,
  verifySignedStatement,
} from "../interop/scitt/envelope.ts";
import { VECTOR_IDS, fixedCheckpointClaims } from "../interop/scitt/make-vectors.ts";

const scittDir = join(dirname(fileURLToPath(import.meta.url)), "..", "interop", "scitt");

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

type Manifest = {
  version: string;
  stability: string;
  vectors: Array<{
    id: string;
    dir: string;
    description: string;
    expected_result: string;
    failure_code?: string;
    expected: Expected;
  }>;
};

function readBytes(path: string): Uint8Array {
  return new Uint8Array(readFileSync(path));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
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

function loadExpected(dir: string): Expected {
  return JSON.parse(readFileSync(join(dir, "expected.json"), "utf8")) as Expected;
}

describe("SCITT envelope vectors", () => {
  it("reads the frozen set and does not require the generator to have just run", () => {
    assert.equal(
      existsSync(join(scittDir, "manifest.json")),
      true,
      "interop/scitt/manifest.json is missing; run node --experimental-strip-types interop/scitt/make-vectors.ts after npm run build:packages",
    );
  });

  it("SHA256SUMS covers every file under v1, in order, with LF names", () => {
    const text = readFileSync(join(scittDir, "SHA256SUMS"), "utf8");
    assert.equal(text.includes("\r"), false);
    assert.equal(text.endsWith("\n"), true);
    const lines = text.split("\n").filter((line) => line.length > 0);
    const rels: string[] = [];
    for (const line of lines) {
      const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
      assert.ok(match, line);
      const digest = createHash("sha256").update(readFileSync(join(scittDir, match[2]!))).digest("hex");
      assert.equal(digest, match[1], match[2]);
      rels.push(match[2]!);
    }
    const onDisk = listFiles(join(scittDir, "v1"))
      .map((path) => path.slice(scittDir.length + 1).replaceAll("\\", "/"))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    assert.deepEqual(rels, onDisk);
  });

  it("manifest vectors match expected.json and the generator's id list", () => {
    const manifest = JSON.parse(readFileSync(join(scittDir, "manifest.json"), "utf8")) as Manifest;
    assert.equal(manifest.version, "v1");
    assert.equal(manifest.stability, "append-only");
    assert.deepEqual(
      manifest.vectors.map((vector) => vector.id),
      [...VECTOR_IDS],
    );
    for (const vector of manifest.vectors) {
      assert.equal(vector.dir, `v1/${vector.id}`);
      const expected = loadExpected(join(scittDir, vector.dir));
      assert.equal(vector.expected_result, expected.result);
      assert.equal(vector.failure_code, expected.failure_code);
      assert.equal(vector.description, expected.description);
      assert.deepEqual(vector.expected, expected);
    }
  });

  for (const id of VECTOR_IDS) {
    it(id, () => {
      const dir = join(scittDir, "v1", id);
      const expected = loadExpected(dir);
      const payload = readBytes(join(dir, "payload.bin"));
      const statementBytes = readBytes(join(dir, "statement.cose"));
      const receiptBytes = readBytes(join(dir, "receipt.cose"));
      const issuerPem = readFileSync(join(dir, "issuer-key.pub"), "utf8");
      const logPem = readFileSync(join(dir, "log-key.pub"), "utf8");

      assert.equal(createHash("sha256").update(payload).digest("hex"), expected.payload_sha256);
      assert.equal(statementBytes[0], 0xd2);
      assert.equal(receiptBytes[0], 0xd2);
      const leaf = Buffer.from(leafEntry(statementBytes)).toString("hex");
      assert.equal(leaf, expected.leaf_entry);

      const statement = verifySignedStatement(statementBytes, issuerPem);
      assert.equal(statement.ok, expected.statement_signature_valid, statement.code);
      assert.equal(statement.iss, expected.protected_header.statement.issuer);
      assert.equal(statement.sub, expected.protected_header.statement.subject);
      assert.equal(statement.contentType, expected.protected_header.statement.content_type);
      assert.equal(statement.contentType, CTY_CHECKPOINT);
      assert.equal(statement.iss, TEST_ISS);
      assert.equal(statement.sub, testSubject(id));
      assert.ok(statement.payload);
      assert.ok(bytesEqual(statement.payload, payload));
      if (expected.statement_signature_valid) assert.equal(statement.code, undefined);
      else assert.equal(statement.code, "BAD_STATEMENT_SIGNATURE");

      const openedStatement = openTaggedSign1(statementBytes);
      assert.equal(openedStatement.ok, true);
      if (!openedStatement.ok) return;
      assert.equal(openedStatement.message.unprotected.$map.length, 0);
      const statementHeader = openedStatement.message.protectedHeader;
      assert.equal(mapGet(statementHeader, 1), expected.protected_header.statement.alg_code);
      assert.equal(expected.protected_header.statement.alg, ALG_NAME_ED25519);
      assert.equal(expected.protected_header.statement.alg_code, -19);
      assert.equal(mapGet(statementHeader, 3), CTY_CHECKPOINT);
      const statementKid = mapGet(statementHeader, 4);
      assert.ok(statementKid instanceof Uint8Array);
      assert.ok(bytesEqual(statementKid, kidFromPublicKeyPem(issuerPem)));
      assert.equal(expected.protected_header.statement.cwt_claims_label, 15);
      const statementClaims = mapGet(statementHeader, 15);
      assert.ok(isCborMap(statementClaims));
      assert.equal(mapGet(statementClaims, 1), expected.protected_header.statement.issuer);
      assert.equal(mapGet(statementClaims, 2), expected.protected_header.statement.subject);

      const receipt = verifyReceipt(receiptBytes, expected.leaf_entry, logPem);
      assert.equal(receipt.ok, expected.receipt_valid, receipt.code);
      if (expected.receipt_valid) {
        assert.equal(receipt.code, undefined);
        assert.equal(receipt.root, expected.reconstructed_root);
        assert.equal(receipt.treeSize, expected.tree_size);
        assert.equal(receipt.leafIndex, expected.leaf_index);
      } else {
        assert.equal(receipt.root, undefined);
        assert.equal(expected.reconstructed_root, null);
        assert.equal(receipt.code, expected.failure_code);
      }
      if (expected.protected_header.receipt.vds === 1) {
        assert.equal(receipt.treeSize, TREE_SIZE);
        assert.equal(receipt.leafIndex, STATEMENT_LEAF_INDEX);
      } else {
        assert.equal(receipt.code, UNSUPPORTED_VDS);
        assert.equal(receipt.treeSize, undefined);
      }

      const openedReceipt = openTaggedSign1(receiptBytes);
      assert.equal(openedReceipt.ok, true);
      if (!openedReceipt.ok) return;
      assert.equal(openedReceipt.message.payload, null);
      const receiptHeader = openedReceipt.message.protectedHeader;
      assert.equal(mapGet(receiptHeader, 1), -19);
      assert.equal(expected.protected_header.receipt.alg, ALG_NAME_ED25519);
      assert.equal(expected.protected_header.receipt.vds_label, 395);
      assert.equal(mapGet(receiptHeader, 395), expected.protected_header.receipt.vds);
      const receiptKid = mapGet(receiptHeader, 4);
      assert.ok(receiptKid instanceof Uint8Array);
      const logKid = kidFromPublicKeyPem(logPem);
      if (id === "fail-bad-receipt-sig") assert.equal(bytesEqual(receiptKid, logKid), false);
      else assert.ok(bytesEqual(receiptKid, logKid));
      const receiptClaims = mapGet(receiptHeader, 15);
      assert.ok(isCborMap(receiptClaims));
      assert.equal(mapGet(receiptClaims, 1), TEST_ISS);
      assert.equal(mapGet(receiptClaims, 2), testSubject(id));
      const vdp = mapGet(openedReceipt.message.unprotected, 396);
      assert.ok(isCborMap(vdp));
      const proofs = mapGet(vdp, -1);
      assert.ok(Array.isArray(proofs) && proofs.length === 1 && proofs[0] instanceof Uint8Array);
      const proof = asArray(decodeCbor(proofs[0]));
      assert.equal(proof[0], expected.tree_size);
      assert.equal(proof[1], expected.leaf_index);
      const path = asArray(proof[2]);
      assert.deepEqual(
        path.map((node) => {
          assert.ok(node instanceof Uint8Array);
          return Buffer.from(node).toString("hex");
        }),
        expected.inclusion_path,
      );

      const honest = merkleOverEntries(logLeafEntries(id, statementBytes));
      assert.equal(honest.proof.treeSize, expected.tree_size);
      assert.equal(honest.proof.leafIndex, expected.leaf_index);
      assert.equal(expected.tree_size, TREE_SIZE);
      assert.equal(expected.leaf_index, STATEMENT_LEAF_INDEX);
      if (expected.failure_code === TAMPERED_INCLUSION_PATH) {
        assert.notEqual(expected.inclusion_path[0], honest.proof.siblings[0]);
        assert.deepEqual(expected.inclusion_path.slice(1), honest.proof.siblings.slice(1));
        assert.equal(
          rfc9162VerifyInclusion(honest.leafHashes[STATEMENT_LEAF_INDEX]!, {
            leafIndex: STATEMENT_LEAF_INDEX,
            treeSize: TREE_SIZE,
            siblings: expected.inclusion_path,
            alg: "rfc9162-sha256",
          }, honest.rootHex),
          false,
        );
      } else {
        assert.deepEqual(expected.inclusion_path, honest.proof.siblings);
      }
      if (expected.receipt_valid) assert.equal(expected.reconstructed_root, honest.rootHex);

      const msg = decodeCoseSign1(payload);
      const claims = checkpointFromCbor(msg.payload);
      assert.deepEqual(claims, fixedCheckpointClaims());
      const presented: SignedCheckpoint = {
        claims,
        publicKeyPem: issuerPem,
        encoding: "cose",
        coseHex: Buffer.from(payload).toString("hex"),
      };
      assert.equal(
        verifyCheckpointUnderPin(presented, issuerPem),
        expected.cedulon_inner_checkpoint.verifies_under_issuer_key,
      );

      const overall = statement.ok && receipt.ok;
      assert.equal(overall, expected.result === "VALID");
      if (expected.result === "VALID") assert.equal(expected.failure_code, undefined);
    });
  }
});
