import { strict as assert } from "node:assert";
import { createPublicKey, verify } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { rfc9162LeafHash, rfc9162VerifyInclusion } from "@cedulon/checkpoint";
import {
  asArray,
  asMap,
  bytesToHex,
  decodeCbor,
  hexToBytes,
  mapGet,
  sigStructure,
} from "@cedulon/cose";

type ExpectedCase = {
  rfc9942_5_2_1_receipt_verifies: boolean;
  claimed_tree_size: number;
  true_tree_size: number;
  claimed_leaf_index: number;
  true_leaf_index: number;
  with_signed_checkpoint_of_true_size: boolean;
  accepted_pairs_size_index: Array<[number, number]>;
};

type ExpectedFile = {
  cases: Record<string, ExpectedCase>;
};

const dataDir = join(dirname(fileURLToPath(import.meta.url)), "rfc9942-receipt-position");
const publicKey = createPublicKey(
  readFileSync(join(dataDir, "keys", "receipt_service_es384_public.pem")),
);
const expectedFile = JSON.parse(
  readFileSync(join(dataDir, "expected.json"), "utf8"),
) as ExpectedFile;

const vectorNames = readdirSync(join(dataDir, "vectors")).sort();
assert.deepEqual(vectorNames, Object.keys(expectedFile.cases).sort());

const COSE_SIGN1_TAG = 0xd2;
const HDR_VDP = 396;
const VDP_INCLUSION_PROOFS = -1;

describe("RFC 9942 receipt-position vectors", () => {
  for (const name of vectorNames) {
    it(name, () => {
      const dir = join(dataDir, "vectors", name);
      const exp = expectedFile.cases[name];
      assert.ok(exp !== undefined, `${name}: missing entry in expected.json`);

      const { signed_root_hex: root } = JSON.parse(
        readFileSync(join(dir, "case.json"), "utf8"),
      ) as { signed_root_hex: string };

      const raw = readFileSync(join(dir, "receipt.cbor"));
      // COSE_Sign1 is CBOR tag 18 (0xd2); decodeCbor has no tag wrapper, so strip the tag byte.
      assert.equal(raw[0], COSE_SIGN1_TAG, `${name}: expected tag-18 COSE_Sign1`);

      const sign1 = asArray(decodeCbor(raw.subarray(1)));
      assert.equal(sign1.length, 4, `${name}: COSE_Sign1 must have 4 elements`);
      const [prot, unprot, payload, sig] = sign1;
      assert.ok(prot instanceof Uint8Array, `${name}: protected header must be bstr`);
      assert.equal(payload, null, `${name}: payload must be detached (null)`);
      assert.ok(sig instanceof Uint8Array, `${name}: signature must be bstr`);

      // RFC 9942: unprotected label 396 holds VDP; -1 holds inclusion proofs as bstr of [tree_size, leaf_index, path].
      const rawVdp = mapGet(asMap(unprot), HDR_VDP);
      assert.ok(rawVdp !== undefined, `${name}: missing VDP header (396)`);
      const vdp = asMap(rawVdp);
      const rawProofs = mapGet(vdp, VDP_INCLUSION_PROOFS);
      assert.ok(rawProofs !== undefined, `${name}: missing inclusion proofs (-1)`);
      const proofs = asArray(rawProofs);
      assert.ok(
        proofs.length >= 1 && proofs[0] instanceof Uint8Array,
        `${name}: inclusion proof must be a bstr`,
      );
      const proofTuple = asArray(decodeCbor(proofs[0]));
      assert.equal(proofTuple.length, 3, `${name}: inclusion proof must be [tree_size, leaf_index, path]`);
      const [treeSize, leafIndex, rawPath] = proofTuple;
      assert.equal(typeof treeSize, "number", `${name}: tree_size must be a number`);
      assert.equal(typeof leafIndex, "number", `${name}: leaf_index must be a number`);

      const siblings = asArray(rawPath).map((node) => {
        assert.ok(node instanceof Uint8Array, `${name}: path element must be bstr`);
        return bytesToHex(node);
      });

      // Verify the ES384 signature over Sig_structure ["Signature1", protected, h'', root].
      const toBeSigned = sigStructure(prot, hexToBytes(root));
      const sigOk = verify("sha384", toBeSigned, { key: publicKey, dsaEncoding: "ieee-p1363" }, sig);
      assert.equal(sigOk, true, `${name}: ES384 signature over detached root failed`);

      assert.equal(treeSize, exp.claimed_tree_size, `${name}: claimed tree size`);
      assert.equal(leafIndex, exp.claimed_leaf_index, `${name}: claimed leaf index`);

      const leafHash = rfc9162LeafHash(readFileSync(join(dir, "entry.bin")));
      const at = (size: number, index: number): boolean =>
        rfc9162VerifyInclusion(
          leafHash,
          { alg: "rfc9162-sha256", treeSize: size, leafIndex: index, siblings },
          root,
        );

      assert.equal(
        at(treeSize, leafIndex),
        exp.rfc9942_5_2_1_receipt_verifies,
        `${name}: verification at claimed (${treeSize}, ${leafIndex})`,
      );
      assert.equal(
        at(exp.true_tree_size, leafIndex),
        exp.with_signed_checkpoint_of_true_size,
        `${name}: verification at true tree size (${exp.true_tree_size}, ${leafIndex})`,
      );

      const pairs: Array<[number, number]> = [];
      for (let s = 1; s <= 2 * exp.true_tree_size + 1; s += 1) {
        for (let i = 0; i < s; i += 1) {
          if (at(s, i)) pairs.push([s, i]);
        }
      }
      assert.deepEqual(pairs, exp.accepted_pairs_size_index, `${name}: accepted (tree_size, leaf_index) pairs`);
    });
  }
});
