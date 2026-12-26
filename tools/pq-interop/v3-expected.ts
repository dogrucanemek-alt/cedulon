/**
 * Writes each `interop/pq/v3` vector file's `expected` member from the
 * TypeScript reference through `tests/pq-v3-vectors.ts`, refusing any
 * single-object file whose verdict, code, detail, or shape refusal differs
 * from `V3_SINGLE_OBJECTS`, and any audit file whose `ok`, findings, warnings,
 * guarantee, or `anchorCoverage` differs from `V3_AUDITS`. Run it after
 * `generate -set v3` and before `checksum -dir`.
 *
 *   node --experimental-strip-types tools/pq-interop/v3-expected.ts interop/pq/v3
 */
import { writeV3Expected } from "../../tests/pq-v3-vectors.ts";

const dir = process.argv[2];
if (dir === undefined || process.argv.length !== 3) {
  console.error("usage: v3-expected.ts <v3 directory>");
  process.exit(2);
}
const { written, unchanged } = writeV3Expected(dir);
for (const name of written) console.log(`wrote expected ${name}`);
console.log(`v3 expected: ${written.length} written, ${unchanged.length} unchanged`);
