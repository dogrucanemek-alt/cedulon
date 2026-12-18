/**
 * Own process: the sign probe caches its first result. The fault is set
 * before the session module is loaded, so a hybrid profile cannot fall
 * back to a classic session.
 */
import { setPqProbeFaultForTests } from "@cedulon/cose";

setPqProbeFaultForTests("sign");
process.env.CEDULON_HYBRID_PROFILE = "1";
delete process.env.CEDULON_STATE_PATH;

const { CedulonSession } = await import("../packages/mcp-server/src/session.ts");
try {
  new CedulonSession({ statePath: null });
  process.stdout.write("started\n");
  process.exit(0);
} catch (err) {
  process.stdout.write(`${err instanceof Error ? err.message : "throw"}\n`);
  process.exit(1);
}
