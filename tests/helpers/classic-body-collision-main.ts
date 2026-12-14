import { audit, type AuditReport } from "@cedulon/audit";
import { requirePositiveRuntime } from "../pq-fixtures.ts";
import { CLASSIC_BODY_SOURCES, CLASSIC_BODY_VARIANTS, classicBodyFixture } from "./classic-body-octets.ts";

/**
 * Run with `--import ./collide-sha256.ts`. For each source of a checkpoint whose
 * PQ half verified, a classic inclusion body whose octets differ from it gets
 * the same SHA-256 as that checkpoint. The hybrid audit must still refuse the
 * body (`pq-signature-missing`, `legacy-object`) and must still accept a body
 * with the same octets. Prints one JSON line; the exit code is 1 when any case
 * is decided otherwise or the collision never reached the hash.
 */
const hooks = globalThis as {
  __cedulonSha256Patched?: string[];
  __cedulonSha256Collision?: { presented: Uint8Array; verified: Uint8Array };
  __cedulonSha256Collisions?: number;
};
const auditHybrid = audit as (input: unknown, policy: unknown) => AuditReport;

if (!requirePositiveRuntime()) {
  console.log(JSON.stringify({ skipped: true }));
} else if ((hooks.__cedulonSha256Patched ?? []).length === 0) {
  console.error("sha256Hex was not wrapped");
  process.exitCode = 1;
} else {
  const fixture = classicBodyFixture();
  const results: Array<{ source: string; variant: string; collide: boolean; collisions: number | undefined; refused: boolean }> = [];
  for (const source of CLASSIC_BODY_SOURCES) {
    for (const variant of CLASSIC_BODY_VARIANTS) {
      const kase = fixture.caseOf(source, variant);
      const collide = variant !== "same-octets";
      hooks.__cedulonSha256Collisions = 0;
      hooks.__cedulonSha256Collision = collide ? { presented: kase.presented, verified: kase.verified } : undefined;
      let report: AuditReport;
      try {
        report = auditHybrid(kase.input, fixture.policy);
      } finally {
        hooks.__cedulonSha256Collision = undefined;
      }
      const refused = report.findings.some(
        (finding) => finding.id === kase.id && finding.code === "pq-signature-missing" && finding.detail === "legacy-object",
      );
      results.push({ source, variant, collide, collisions: hooks.__cedulonSha256Collisions, refused });
    }
  }
  const wrong = results.filter((r) => r.refused !== r.collide || (r.collide && r.collisions === 0));
  console.log(JSON.stringify({ patched: hooks.__cedulonSha256Patched, results }));
  if (wrong.length > 0) process.exitCode = 1;
}
