/**
 * The measurement script keeps one SLH-DSA key pair on one signing variant.
 * These cases use byte arrays as stand-in public keys, so the check runs
 * without cryptography or the openssl command-line tool.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkSlhKeySeparation } from "../scripts/cose-slh-dsa-256s-measure.mjs";

const runSha2 = Uint8Array.from([1, 2, 3, 4]);
const runShake = Uint8Array.from([5, 6, 7, 8]);
const vectorSha2 = Uint8Array.from([9, 10, 11, 12]);
const vectorShake = Uint8Array.from([13, 14, 15, 16]);

function intended() {
  return {
    runKeys: [
      { algorithm: "SLH-DSA-SHA2-256s", publicKey: runSha2 },
      { algorithm: "SLH-DSA-SHAKE-256s", publicKey: runShake },
    ],
    vectorKeys: [
      { algorithm: "SLH-DSA-SHA2-256s", publicKey: vectorSha2 },
      { algorithm: "SLH-DSA-SHAKE-256s", publicKey: vectorShake },
    ],
    uses: [
      {
        algorithm: "SLH-DSA-SHA2-256s",
        path: "hedged" as "hedged" | "deterministic",
        role: "run" as "run" | "vector",
        publicKey: runSha2,
      },
      {
        algorithm: "SLH-DSA-SHA2-256s",
        path: "deterministic" as "hedged" | "deterministic",
        role: "vector" as "run" | "vector",
        publicKey: vectorSha2,
      },
      {
        algorithm: "SLH-DSA-SHAKE-256s",
        path: "hedged" as "hedged" | "deterministic",
        role: "run" as "run" | "vector",
        publicKey: runShake,
      },
      {
        algorithm: "SLH-DSA-SHAKE-256s",
        path: "deterministic" as "hedged" | "deterministic",
        role: "vector" as "run" | "vector",
        publicKey: vectorShake,
      },
    ],
  };
}

describe("SLH-DSA key separation for the measurement script", () => {
  it("accepts distinct run and vector keys used on the intended paths", () => {
    assert.doesNotThrow(() => checkSlhKeySeparation(intended()));
  });

  it("refuses equal run and vector public keys and names the algorithm", () => {
    const input = intended();
    input.runKeys[0]!.publicKey = vectorSha2;
    input.uses[0]!.publicKey = vectorSha2;
    assert.throws(() => checkSlhKeySeparation(input), /SLH-DSA-SHA2-256s/);
  });

  it("refuses a vector key on the hedged signing path and names the algorithm", () => {
    const input = intended();
    input.uses[0] = {
      algorithm: "SLH-DSA-SHA2-256s",
      path: "hedged",
      role: "vector",
      publicKey: vectorSha2,
    };
    assert.throws(() => checkSlhKeySeparation(input), /SLH-DSA-SHA2-256s/);
  });

  it("refuses a run key on the deterministic signing path and names the algorithm", () => {
    const input = intended();
    input.uses[1] = {
      algorithm: "SLH-DSA-SHA2-256s",
      path: "deterministic",
      role: "run",
      publicKey: runSha2,
    };
    assert.throws(() => checkSlhKeySeparation(input), /SLH-DSA-SHA2-256s/);
  });
});
