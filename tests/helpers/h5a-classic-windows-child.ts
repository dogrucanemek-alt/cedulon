/**
 * Child process for the classic multi-window equality case. The parent test
 * file does not import this module, so the v0.23.0 call-site finder does not
 * treat the `auditWindows` call as a test-file site or as an unresolved helper
 * access.
 */
import { auditWindows } from "@cedulon/audit";

import { h5aEqualityInputs, reviveH5aEqualityInput } from "./h5a-run-audit-equality.ts";

const name = process.argv[2];
if (name === undefined) {
  process.stderr.write("usage: h5a-classic-windows-child.ts <case>\n");
  process.exit(2);
}
const item = h5aEqualityInputs[name];
if (item === undefined || item.kind !== "auditWindows") {
  process.stderr.write(`${name}: not a classic auditWindows equality case\n`);
  process.exit(2);
}
const report = auditWindows(reviveH5aEqualityInput(item.input) as Parameters<typeof auditWindows>[0]);
process.stdout.write(JSON.stringify(report));
