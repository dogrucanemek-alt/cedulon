/**
 * Simulates the Node 22 CI job on a newer Node, for one test run:
 * `process.versions.node` reads 22.12.0, and generating an ML-DSA key throws
 * and is counted, as on a runtime without the algorithm. At exit the count is
 * printed to stderr.
 *
 *   node --import ./tests/helpers/node22-preload.mjs --experimental-strip-types \
 *     --test --test-isolation=none <test files>
 *
 * Run the files in one process (`--test-isolation=none`) so the count covers
 * every file. A test module that makes an ML-DSA key while it loads, or while
 * its tests are defined, fails here and raises the count.
 */
import crypto from "node:crypto";
import { syncBuiltinESMExports } from "node:module";

const SIMULATED = "22.12.0";

Object.defineProperty(process, "versions", {
  value: Object.freeze({ ...process.versions, node: SIMULATED }),
  enumerable: true,
  configurable: true,
  writable: false,
});

let attempts = 0;
const mlDsa = (type) => typeof type === "string" && /^ml-dsa/i.test(type);

for (const name of ["generateKeyPairSync", "generateKeyPair"]) {
  const original = crypto[name];
  crypto[name] = function generateUnlessMlDsa(type, ...rest) {
    if (mlDsa(type)) {
      attempts += 1;
      throw new Error(`ML-DSA key generation is not available on Node ${SIMULATED}`);
    }
    return original.call(this, type, ...rest);
  };
}
syncBuiltinESMExports();

process.on("exit", (code) => {
  process.stderr.write(`node ${process.versions.node} simulated: ML-DSA key generation attempts ${attempts}, exit ${code}\n`);
});
