/**
 * CORE06-c14. Tiago Pinto's tranche-1 pass is named in Implementation
 * Status, and the clause that said no independent reconciliation
 * implementation is known does not remain.
 */
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const flat = (s: string) => s.replace(/\s+/g, " ").trim();

const TIAGO = [
  "Tiago Pinto ran a pre-registered, timestamped implementation pass of the tranche-1 audit (core-05 Section 12.1 steps 1 to 11 and checkpoint-01 Section 2.5 steps 1 to 3).",
  "The implementation was built from the posted text and frozen before it was compared with this codebase.",
  "Its author had seen parts of the public repository before, so it is not a clean-room result.",
];

describe("core-06 c14", () => {
  it("names the tranche-1 pass and drops the false reconciliation sentence", () => {
    const text = readFileSync(join(root, "spec/draft-dogru-cedulon-core-06.md"), "utf8").replace(/\r\n/g, "\n");
    const start = text.indexOf("Maturity:");
    const end = text.indexOf("Coverage:", start);
    assert.ok(start >= 0 && end > start);
    const maturity = flat(text.slice(start, end));
    for (const sentence of TIAGO) assert.ok(maturity.includes(sentence), sentence);
    assert.equal(
      flat(text).includes("no independent implementation of the reconciliation algorithm is known to the author"),
      false,
    );
  });
});
