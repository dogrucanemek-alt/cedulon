/**
 * The hybrid audit without `checkpointSlh` against the base build, binding
 * decision 1 of `spec/notes/design-slh-dsa-checkpoint.md`: a verifier that
 * does not configure the SLH-DSA signature reads none of its members, and its
 * report or exception is the base build's on the same inputs, with and
 * without the members, at every entry.
 *
 * Compared as `tests/audit-windows-v0230.test.ts` compares with v0.23.0: the
 * tag `v0.24.0` is extracted with `git archive`, linked to this tree's
 * installed dependencies and built with `npm run build:packages`. Each tree
 * builds its own policy from the same
 * configuration, and each call gets a fresh input. Whole reports, or the
 * exception messages, are compared with `isDeepStrictEqual`.
 *
 * As a control, the shapes that a policy with `checkpointSlh` refuses, bounds
 * or judges on this tree are named, so the equality is never over members
 * that the audit would ignore anyway.
 */
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { AUDIT_MAX_CHECKPOINTS, HYBRID_AUDIT_HEX_BUDGET, audit, auditHybrid, auditWindowsHybrid } from "@cedulon/audit";
import {
  ENTRIES,
  data,
  fx,
  getter,
  listWithGetterAtZero,
  objects,
  outcome,
  slhObject,
  type AuditApi,
  type Members,
  type Outcome,
} from "./helpers/slh-audit-input.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";
import { extractTag, removeTag } from "./helpers/v0230-tree.ts";

/** The published release, as `tests/audit-windows-v0230.test.ts` names `v0.23.0`. */
const BASE = "v0.24.0";

/** The entries of this tree's build. */
const thisTree: AuditApi = { audit, auditHybrid, auditWindowsHybrid };

type Shape = {
  name: string;
  /** Fresh members, with a counter for every getter among them. */
  members(reads: { count: number }): Members;
  /** Whether a policy with `checkpointSlh` refuses or bounds these members on this tree. */
  acted: boolean;
};

let overBudget: string | undefined;
function overBudgetHex(): string {
  overBudget ??= "0".repeat(HYBRID_AUDIT_HEX_BUDGET + 1);
  return overBudget;
}

const SHAPES: readonly Shape[] = [
  { name: "no member", members: () => ({}), acted: false },
  {
    name: "a list of two objects and an anchor object",
    members: () => ({ checkpointSlh: data(objects(2)), anchorCheckpointSlh: data(slhObject()) }),
    // With checkpointSlh each object is judged, and these do not decode.
    acted: true,
  },
  { name: "an empty list", members: () => ({ checkpointSlh: data([]) }), acted: false },
  { name: "one object, not a list", members: () => ({ checkpointSlh: data(slhObject()) }), acted: true },
  { name: "null", members: () => ({ checkpointSlh: data(null) }), acted: true },
  { name: "a string", members: () => ({ checkpointSlh: data("x") }), acted: true },
  {
    name: `${AUDIT_MAX_CHECKPOINTS + 1} objects`,
    members: () => ({ checkpointSlh: data(objects(AUDIT_MAX_CHECKPOINTS + 1)) }),
    acted: true,
  },
  {
    name: `${AUDIT_MAX_CHECKPOINTS + 1} objects with a getter at index 0`,
    members: (reads) => ({ checkpointSlh: data(listWithGetterAtZero(AUDIT_MAX_CHECKPOINTS + 1, reads)) }),
    acted: true,
  },
  {
    name: `${AUDIT_MAX_CHECKPOINTS} objects with a getter at index 0`,
    members: (reads) => ({ checkpointSlh: data(listWithGetterAtZero(AUDIT_MAX_CHECKPOINTS, reads)) }),
    acted: false,
  },
  { name: "a getter on checkpointSlh", members: (reads) => ({ checkpointSlh: getter(objects(2), reads) }), acted: false },
  {
    name: "a getter on an object's slhCoseHex",
    members: (reads) => {
      const object: Record<string, unknown> = { slh: 1 };
      Object.defineProperty(object, "slhCoseHex", getter("00", reads));
      return { checkpointSlh: data([object]) };
    },
    acted: false,
  },
  {
    name: "a list slhCoseHex over the hex budget",
    members: () => ({ checkpointSlh: data([slhObject(overBudgetHex())]) }),
    acted: true,
  },
  {
    name: "an anchor slhCoseHex over the hex budget",
    members: () => ({ anchorCheckpointSlh: data(slhObject(overBudgetHex())) }),
    acted: true,
  },
  {
    name: "a getter on anchorCheckpointSlh",
    members: (reads) => ({ anchorCheckpointSlh: getter(slhObject(), reads) }),
    acted: false,
  },
];

function brief(result: Outcome): string {
  return JSON.stringify(result).slice(0, 300);
}

describe("the hybrid audit without checkpointSlh against the base build", () => {
  let tree: string | undefined;
  let base: AuditApi | undefined;
  const links: string[] = [];

  before(async () => {
    if (!requirePositiveRuntime()) return;
    tree = mkdtempSync(join(tmpdir(), "cedulon-slh-base-"));
    extractTag(tree, links, BASE);
    base = (await import(pathToFileURL(join(tree, "packages", "audit", "dist", "index.js")).href)) as AuditApi;
  });

  after(() => {
    if (tree !== undefined) removeTag(tree, links);
  });

  for (const entry of ENTRIES) {
    it(`${entry.name}: every shape of the members, and none, gives the base build's report or exception and calls no getter; with checkpointSlh this tree acts on the shapes it refuses, bounds or judges`, () => {
      if (!requirePositiveRuntime()) return;
      const { plain, withSlh } = fx();
      const differences: string[] = [];
      const controls: string[] = [];
      for (const shape of SHAPES) {
        const reads = { count: 0 };
        const onBase = outcome(() => entry.run(base!, entry.input(shape.members(reads)), plain));
        const here = outcome(() => entry.run(thisTree, entry.input(shape.members(reads)), plain));
        if (!isDeepStrictEqual(here, onBase)) differences.push(`${shape.name}: base ${brief(onBase)}; here ${brief(here)}`);
        const configured = outcome(() => entry.run(thisTree, entry.input(shape.members(reads)), withSlh));
        if (isDeepStrictEqual(configured, here) === shape.acted) {
          controls.push(`${shape.name}: with checkpointSlh ${brief(configured)}; without ${brief(here)}`);
        }
        assert.equal(reads.count, 0, `${shape.name}: getter calls`);
      }
      assert.deepEqual(differences, []);
      assert.deepEqual(controls, []);
    });
  }
});
