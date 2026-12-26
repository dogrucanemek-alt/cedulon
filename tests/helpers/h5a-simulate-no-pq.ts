/**
 * Makes `PQ_RUNTIME` of `tests/pq-fixtures.ts` false in this process, as on a
 * runtime without ML-DSA-87. The packages keep their own probes.
 */
const [major, minor] = process.versions.node.split(".").map(Number);
if (major! > 24 || (major === 24 && minor! >= 6)) {
  const versions = Object.getOwnPropertyDescriptor(process, "versions")!;
  Object.defineProperty(process, "versions", {
    ...versions,
    value: Object.freeze({ ...process.versions, node: "24.5.0" }),
  });
}
