/**
 * Writes each `interop/pq/v2` vector file's `expected` member from the
 * TypeScript reference: the function the file's `verify` names, on its
 * `input`, through the argument table of tests/pq-v2-vectors.ts. Run it after
 * `generate -set v2` and before `checksum -dir`.
 *
 *   node --experimental-strip-types tools/pq-interop/v2-expected.ts interop/pq/v2
 */
import { writeExpected } from "../../tests/pq-v2-vectors.ts";

const dir = process.argv[2];
if (dir === undefined || process.argv.length !== 3) {
  console.error("usage: v2-expected.ts <v2 directory>");
  process.exit(2);
}
const { written, unchanged } = await writeExpected(dir);
for (const rel of written) console.log(`wrote expected ${rel}`);
console.log(`v2 expected: ${written.length} written, ${unchanged.length} unchanged`);
