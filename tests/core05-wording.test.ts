import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  anchorParityFailures,
  anchorTermFailures,
  consecutiveEpochScopeFailures,
  decoderFloorFailures,
  encodingTermFailures,
  genesisParityFailures,
  publishedPackagesFailures,
  literalJsonNullFailures,
  settleEngineFailures,
  strayAnchorTargets,
  strayGenesisTargets,
  windowCoverageScopeFailures,
  trustRootSiteFailures,
  withholdingScopeFailures,
  workspacePackages,
} from "../scripts/core05-wording.ts";
import { core00FamilyPaths, livingCoreDraftPath } from "../scripts/latest-draft.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const core = readFileSync(livingCoreDraftPath(root), "utf8");
const checkpointPath = core00FamilyPaths(root).find((p) =>
  basename(p).startsWith("draft-dogru-cedulon-checkpoint-"),
);
if (checkpointPath === undefined) {
  throw new Error("no living checkpoint draft");
}
const checkpoint = readFileSync(checkpointPath, "utf8");
const specPage = readFileSync(join(root, "site", "spec.html"), "utf8");
const wordingRed = (...parts: string[]) =>
  readFileSync(join(root, "tests", "fixtures", "wording-red", ...parts), "utf8");

/** Replace `from` in `text`, line breaks aside; a fixture that changes nothing is a broken fixture. */
function swap(text: string, from: string, to: string): string {
  const pattern = new RegExp(from.trim().split(/\s+/).map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("\\s+"));
  assert.match(text, pattern, `fixture text not found: ${from}`);
  return text.replace(pattern, to);
}

/**
 * The living draft says the ten packages are published. The cases below were
 * written against the pre-publish wording, so restore it: both prepared
 * sentences, each with "npm serves those ten at 0.24.0.", and the sentences
 * that say this revision is in no published version yet. A published sentence
 * may name any version. The restored text is the base wording, so a wrong
 * version still yields a variant and the live draft is what the caller refuses.
 */
function preparedWorkspaceDraft(live: string): string {
  const flex = (phrase: string): RegExp =>
    new RegExp(
      phrase
        .trim()
        .split(/\s+/)
        .map((word) => (word === "VER" ? "\\d+\\.\\d+\\.\\d+" : word === "NUM" ? "(\\d+)" : word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")))
        .join("\\s+"),
    );
  const replaceFound = (text: string, pattern: RegExp, to: string, label: string): string => {
    assert.match(text, pattern, `fixture text not found: ${label}`);
    return text.replace(pattern, to);
  };
  let text = replaceFound(
    live,
    flex("NUM cases, 4 skipped, and the ten workspace packages are published at VER as this revision is written."),
    "$1 cases, 4 skipped. The ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
    "changelog published sentence",
  );
  text = replaceFound(
    text,
    flex("and the ten workspace packages are published at VER as this revision is written."),
    "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
    "distribution published sentence",
  );
  return replaceFound(
    text,
    flex(
      "working tree. The npm record of 0.25.0 names commit `94b61f020e62c90b31b0955cc189b1d59d464c3a`, and as this revision is written no file under `packages/` has changed since that commit.",
    ),
    "working tree, with one limit: every change the 0.25.0 section of the companion repository's `docs/UPGRADING.md` lists as new is in this working tree and in no published version yet. That section is the list. This sentence does not repeat it.",
    "measured publish sentence",
  );
}

describe("MUST-T11-20 names one anchor target in both documents", () => {
  it("the core document and the checkpoint companion both take the lowest epoch in the working set", () => {
    assert.deepEqual(anchorParityFailures(core, checkpoint), []);
  });

  it("RED: a MUST-T11-20 row that chains the lowest presented checkpoint is caught", () => {
    const drifted = swap(
      checkpoint,
      "the checkpoint with the lowest epoch in the working set of {{CEDULON-CORE}} MUST be chained",
      "the presented checkpoint with the lowest epoch MUST be chained",
    );
    const failures = anchorParityFailures(core, drifted);
    assert.ok(failures.some((f) => f.startsWith("checkpoint: the MUST-T11-20 row")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("names an anchor target outside the working set")), failures.join(" | "));
  });

  it("RED: an anchor defined against the lowest presented checkpoint is caught in either document", () => {
    const cp = swap(
      checkpoint,
      "preceding the checkpoint with the lowest epoch in the working set.",
      "preceding the presented checkpoint with the lowest epoch.",
    );
    assert.ok(anchorParityFailures(core, cp).some((f) => f.startsWith("checkpoint: the anchor is not defined")));
    const co = swap(
      core,
      "immediately preceding the checkpoint with the lowest epoch in the working set.",
      "immediately preceding the first presented checkpoint.",
    );
    const failures = anchorParityFailures(co, checkpoint);
    assert.ok(failures.some((f) => f.startsWith("core: the anchor is not defined")), failures.join(" | "));
    assert.ok(failures.some((f) => f.startsWith("core: names an anchor target")), failures.join(" | "));
  });

  it("a sentence about the chain without an anchor is about genesis, not the anchor target", () => {
    assert.deepEqual(
      strayAnchorTargets("Without an anchor, the first checkpoint in a presented chain is the genesis checkpoint."),
      [],
    );
    assert.equal(
      strayAnchorTargets("With a valid anchor the presented checkpoint with the lowest epoch is not a genesis checkpoint.").length,
      1,
    );
  });
});

describe("without an anchor, genesis is the lowest epoch in the working set", () => {
  it("both documents place the genesis checkpoint in the working set", () => {
    assert.deepEqual(genesisParityFailures(core, checkpoint), []);
  });

  it("RED: drafts that named genesis over the presented chain are caught", () => {
    const oldCore = wordingRed("genesis-presented-chain-core.md");
    const oldCheckpoint = wordingRed("genesis-presented-chain-checkpoint.md");
    const failures = genesisParityFailures(oldCore, oldCheckpoint);
    assert.ok(failures.some((f) => f.startsWith("core:")), failures.join(" | "));
    assert.ok(failures.some((f) => f.startsWith("checkpoint:")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("outside the working set") || f.includes("no sentence places")), failures.join(" | "));
  });

  it("RED: a genesis sentence that names the first presented checkpoint is caught", () => {
    assert.equal(
      strayGenesisTargets("Without an anchor, the first checkpoint in a presented chain is the genesis checkpoint.").length,
      1,
    );
    assert.equal(
      strayGenesisTargets(
        "Without an anchor checkpoint it is anchored at its genesis: the presented checkpoint with the lowest epoch is the genesis checkpoint of CEDULON-CHECKPOINT.",
      ).length,
      1,
    );
    assert.deepEqual(
      strayGenesisTargets(
        "Without an anchor, the checkpoint with the lowest epoch in the working set is the genesis checkpoint of the chain.",
      ),
      [],
    );
  });
});

describe("MUST-T11-8 and window-coverage run on the working set", () => {
  it("both documents scope window-coverage and consecutive epochs to the working set", () => {
    assert.deepEqual(windowCoverageScopeFailures(core, checkpoint), []);
    assert.deepEqual(consecutiveEpochScopeFailures(core, checkpoint), []);
  });

  it("RED: drafts that scoped coverage to presented checkpoints are caught", () => {
    const oldCore = wordingRed("window-presented-scope-core.md");
    const oldCheckpoint = wordingRed("window-presented-scope-checkpoint.md");
    const windowFailures = windowCoverageScopeFailures(oldCore, oldCheckpoint);
    assert.ok(windowFailures.some((f) => f.startsWith("checkpoint:")), windowFailures.join(" | "));
    assert.ok(windowFailures.some((f) => f.startsWith("core:")), windowFailures.join(" | "));
    const epochFailures = consecutiveEpochScopeFailures(oldCore, oldCheckpoint);
    assert.ok(epochFailures.some((f) => f.startsWith("checkpoint:")), epochFailures.join(" | "));
    assert.ok(epochFailures.some((f) => f.startsWith("core:")), epochFailures.join(" | "));
  });

  it("RED: a MUST-T11-8 row that says Presented checkpoint epochs is caught", () => {
    const drifted = swap(
      checkpoint,
      "Checkpoint epochs of the working set of {{CEDULON-CORE}} MUST be consecutive and adjacent windows of that set MUST meet at `endMs = next.startMs`.",
      "Presented checkpoint epochs MUST be consecutive and adjacent windows MUST meet at `endMs = next.startMs`.",
    );
    const failures = consecutiveEpochScopeFailures(core, drifted);
    assert.ok(failures.some((f) => f.includes("MUST-T11-8")), failures.join(" | "));
  });

  it("RED: a step 2 that runs against presented checkpoint windows is caught", () => {
    const drifted = swap(
      checkpoint,
      "The check runs against the windows of the working set of {{CEDULON-CORE}}",
      "The check runs against the presented checkpoint windows",
    );
    const failures = windowCoverageScopeFailures(core, drifted);
    assert.ok(failures.some((f) => f.includes("step 2")), failures.join(" | "));
  });
});

describe("MUST-T11-11 withholding answers to a usable issuer root", () => {
  it("abstract, steps 4/6, MUST-T11-3, MUST-T11-11, checkpoint-withheld and MUST-T11-16 stay consistent", () => {
    assert.deepEqual(withholdingScopeFailures(checkpoint), []);
  });

  it("RED: a draft that withheld or equivocated on any verified witness receipt is caught", () => {
    const old = wordingRed("withholding-any-verified-receipt.md");
    const failures = withholdingScopeFailures(old);
    assert.ok(failures.some((f) => f.includes("abstract")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("step 4")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("step 6")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("MUST-T11-3")), failures.join(" | "));
  });

  it("RED: rows that withheld on any verified witness receipt are caught", () => {
    const old = wordingRed("withholding-verified-receipt-rows.md");
    const failures = withholdingScopeFailures(old);
    assert.ok(failures.some((f) => f.includes("MUST-T11-11")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("checkpoint-withheld")), failures.join(" | "));
  });

  it("RED: dropping the usable-issuer-root bound from MUST-T11-11 is caught", () => {
    const drifted = swap(
      checkpoint,
      "A receipt whose statement body verifies under a usable issuer root (`MUST-T11-16`) and that binds a checkpoint absent from the presented chain MUST be reported as a withheld checkpoint, and MUST NOT be reported as a window coverage failure.",
      "A verified receipt binding a checkpoint absent from the presented chain MUST be reported as a withheld checkpoint, and MUST NOT be reported as a window coverage failure.",
    );
    const failures = withholdingScopeFailures(drifted);
    assert.ok(failures.some((f) => f.includes("MUST-T11-11") && f.includes("usable issuer root")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("still withholds on any verified receipt")), failures.join(" | "));
  });
});

describe("site/spec.html separates a missing pin from a mismatched pin", () => {
  it("the Trust roots bullet matches the issuer-root rule", () => {
    assert.deepEqual(trustRootSiteFailures(specPage), []);
  });

  it("RED: a Trust roots bullet that never-checks and conflates missing with mismatched is caught", () => {
    const old = wordingRed("trust-roots-never-checks.html");
    const failures = trustRootSiteFailures(old);
    assert.ok(failures.some((f) => f.includes("never checks")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("missing pin and a mismatched pin")), failures.join(" | "));
  });
});

describe("the MUST-T4-19 floor refuses nothing on size alone and accepts nothing on its own", () => {
  it("the floor paragraph and the MUST-T4-19 row both say otherwise conforming and solely because of resource bounds", () => {
    assert.deepEqual(decoderFloorFailures(core), []);
  });

  it("RED: a MUST-T4-19 row that obliges acceptance of every input within the floor is caught", () => {
    const drifted = swap(
      core,
      "An otherwise conforming input within the floor fixed in {{presented-form}} (65536 encoded octets, 16 levels of nesting, 4096 elements, 16384 octets in a string) MUST NOT be refused solely because of resource bounds, so that two conforming verifiers do not differ over the same input on size alone.",
      "It MUST accept every input within the floor fixed in {{presented-form}} (65536 encoded octets, 16 levels of nesting, 4096 elements, 16384 octets in a string), so that two conforming verifiers do not accept and refuse the same input.",
    );
    const failures = decoderFloorFailures(drifted);
    assert.ok(failures.some((f) => f.startsWith("the MUST-T4-19 row does not say")), failures.join(" | "));
    assert.ok(failures.some((f) => f === 'the MUST-T4-19 row obliges acceptance: "MUST accept"'), failures.join(" | "));
  });

  it("RED: a floor paragraph that says a verifier MUST accept an input within the floor is caught", () => {
    const drifted = swap(
      core,
      "an otherwise conforming input within 65536 octets of encoded CBOR, 16 levels of nesting below the outermost item, 4096 elements in an array or pairs in a map, and 16384 octets in a single string MUST NOT be refused solely because of resource bounds, and a verifier MAY refuse",
      "a verifier MUST accept an audit input within 65536 octets of encoded CBOR, 16 levels of nesting below the outermost item, 4096 elements in an array or pairs in a map, and 16384 octets in a single string, and MAY refuse",
    );
    const failures = decoderFloorFailures(drifted);
    assert.ok(failures.some((f) => f.startsWith("the floor paragraph does not say")), failures.join(" | "));
    assert.ok(failures.some((f) => f.startsWith("the floor paragraph obliges acceptance")), failures.join(" | "));
  });

  it("RED: dropping the sentence that the floor does not make an input conforming is caught", () => {
    const drifted = swap(core, "The floor does not make an input conforming:", "Within it:");
    assert.ok(decoderFloorFailures(drifted).some((f) => f.includes("does not make an input conforming")));
  });
});

describe("anchor checkpoint and Transparency Service are two terms", () => {
  it("the definitions, the diagram label and the section heading keep them apart", () => {
    assert.deepEqual(anchorTermFailures(core), []);
  });

  it("RED: an Anchor term defined as the SCITT service is caught", () => {
    const drifted = swap(
      core,
      "Transparency Service: : An optional SCITT Transparency Service",
      "Anchor:\n: An optional SCITT Transparency Service",
    );
    const failures = anchorTermFailures(drifted);
    assert.ok(failures.some((f) => f.startsWith("definitions: Transparency Service is not defined")), failures.join(" | "));
    assert.ok(failures.some((f) => f === 'definitions: "Anchor" is defined as the SCITT service'), failures.join(" | "));
  });

  it("RED: an anchor checkpoint definition that drops 'not a Transparency Service' is caught", () => {
    const drifted = swap(core, "It is a checkpoint, not a Transparency Service.", "");
    assert.ok(anchorTermFailures(drifted).some((f) => f.startsWith("definitions: Anchor checkpoint")));
  });

  it("RED: a diagram box labelled Anchor / SCITT is caught", () => {
    const drifted = core.replace("    Transparency Service (optional)  Report", "             Anchor / SCITT (optional)  Report");
    assert.notEqual(drifted, core);
    const failures = anchorTermFailures(drifted);
    assert.deepEqual(failures, [
      "diagram: the optional SCITT box is not labelled Transparency Service",
      "diagram: a box is labelled Anchor",
    ]);
  });

  it("RED: a section headed Anchor / SCITT is caught", () => {
    const drifted = core.replace("## Transparency Service (SCITT) {#transparency-service}", "## Anchor / SCITT");
    assert.notEqual(drifted, core);
    assert.deepEqual(anchorTermFailures(drifted), [
      "heading: no Transparency Service (SCITT) section",
      'heading: "## Anchor / SCITT" names the SCITT section an anchor',
    ]);
  });
});

describe("CBOR and JSON encodings are named apart", () => {
  it("CBOR is deterministic CBOR and a decoded claim map; JSON is the canonical encoding", () => {
    assert.deepEqual(encodingTermFailures(core), []);
  });

  it("RED: a MUST-T4-2 that compares canonical bytes is caught", () => {
    const drifted = swap(
      core,
      "or whose decoded claim map does not match the presented claims. |",
      "or whose canonical bytes do not match the signed payload. |",
    );
    const failures = encodingTermFailures(drifted);
    assert.ok(failures.some((f) => f.startsWith("MUST-T4-2: does not reject a decoded claim map")), failures.join(" | "));
    assert.ok(failures.some((f) => f.startsWith('names "canonical bytes"')), failures.join(" | "));
  });

  it("RED: a Receipt Issuer paragraph that rejects a byte mismatch is caught", () => {
    const drifted = swap(
      core,
      "Verifiers reject bad signatures and a decoded claim map that does not match the presented claims (`MUST-T4-2`).",
      "Verifiers reject bad signatures and byte mismatch (`MUST-T4-2`).",
    );
    const failures = encodingTermFailures(drifted);
    assert.ok(failures.some((f) => f.startsWith("Receipt Issuer: verifiers are not said")), failures.join(" | "));
    assert.ok(failures.some((f) => f.startsWith("Receipt Issuer: a CBOR check is named canonical")), failures.join(" | "));
  });

  it("RED: a CBOR encoding called canonical anywhere in the document is caught", () => {
    const drifted = swap(
      core,
      "signs a Spend Receipt over the deterministic CBOR encoding of its claims",
      "signs a Spend Receipt over the canonical CBOR encoding of its claims",
    );
    const failures = encodingTermFailures(drifted);
    assert.ok(failures.some((f) => f.startsWith("calls a CBOR encoding canonical")), failures.join(" | "));
  });
});

describe("the published-package sentence follows the workspace", () => {
  const packages = workspacePackages(root);
  // preReleaseStatus is STATUS as it read while 0.25.0 was prepared.
  // postReleaseStatus is that page once 0.25.0 is the version an installed
  // package answers. A premature "published" claim is read from preparedCore,
  // which restores the pre-publish wording, against preReleaseStatus. The
  // live draft and the live STATUS page have both moved on.
  const preReleaseStatus = [
    "`0.25.0` is prepared in this tree and is not a published npm release; the tag",
    "publishes it, and this paragraph is brought up to what was published once the",
    "registry answers.",
    "",
    "`0.24.0` is published on npm across all ten packages, each with a SLSA v1",
    "provenance attestation and reporting `gitHead` `53ccc08`, and it is what an",
    "installed package now answers.",
    "",
    "Ten packages are published on npm at `0.24.0`, so the server runs without a",
    "clone: `npx -y @cedulon/mcp-server`.",
  ].join("\n");
  const postReleaseStatus = [
    "`0.25.0` is published on npm across all ten packages, each with a SLSA v1",
    "provenance attestation and reporting `gitHead` `b0ef2d8`, and it is what an",
    "installed package now answers.",
    "",
    "`0.24.0` is published on npm across all ten packages, each with a SLSA v1",
    "provenance attestation and reporting `gitHead` `53ccc08`, and it is what an",
    "installed package answered until 0.25.0. It comes out of a line-by-line review.",
    "",
    "Ten packages are published on npm at `0.25.0`, so the server runs without a",
    "clone: `npx -y @cedulon/mcp-server`.",
  ].join("\n");
  const preparedCore = preparedWorkspaceDraft(core);

  it("the count and version are those of the public workspace packages", () => {
    assert.ok(packages.some((p) => !p.private), "no public workspace package found");
    assert.ok(packages.some((p) => p.private), "the private workspace packages were not read");
    assert.deepEqual(
      publishedPackagesFailures(core, packages, readFileSync(join(root, "docs", "STATUS.md"), "utf8")),
      [],
    );
    assert.deepEqual(publishedPackagesFailures(core, packages, postReleaseStatus), []);
    // The prepared wording stands under STATUS as it read before the publish and as it reads after.
    assert.deepEqual(publishedPackagesFailures(preparedCore, packages, preReleaseStatus), []);
    assert.deepEqual(publishedPackagesFailures(preparedCore, packages, postReleaseStatus), []);
    assert.deepEqual(publishedPackagesFailures(core, packages, preReleaseStatus), [
      "the core document says the workspace packages are published at 0.25.0; STATUS says published on npm at 0.24.0",
    ]);
    // PUBLISHED_PACKAGES.exec reads only the first match. The change-log sentence
    // and the distribution note each name 0.25.0 on their own.
    const flat = core.replace(/\s+/g, " ");
    const places = [
      ...flat.matchAll(/the (\w+) workspace packages are published at (\d+\.\d+\.\d+) as this revision is written/g),
    ];
    assert.equal(places.length, 2);
    const bulletin = places[0]!;
    const distribution = places[1]!;
    assert.equal(flat.slice(bulletin.index! - 15, bulletin.index), "4 skipped, and ");
    assert.equal(bulletin[2], "0.25.0");
    assert.equal(flat.slice(distribution.index! - 14, distribution.index), "reversal, and ");
    assert.equal(distribution[2], "0.25.0");
  });

  it("RED: published at the workspace version is refused while this revision is in no published version yet", () => {
    // Manifest agreement is not enough. The same paragraph still says this
    // revision's additions are in no published version yet.
    const early = swap(
      preparedCore,
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
      "and the ten workspace packages are published at 0.25.0 as this revision is written.",
    );
    assert.match(early, /in no published version yet/);
    const failures = publishedPackagesFailures(early, packages);
    assert.ok(
      failures.some((f) => /published at 0\.25\.0/.test(f) && /in no published version yet/.test(f)),
      failures.join(" | "),
    );
    assert.equal(
      failures.some((f) => f.includes("public workspace packages are at")),
      false,
      failures.join(" | "),
    );
  });

  it("RED: published at a version STATUS does not name is refused without the exact not-yet sentence", () => {
    const early = swap(
      preparedCore,
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
      "and the ten workspace packages are published at 0.25.0 as this revision is written.",
    );
    const status = preReleaseStatus;
    const paraphrased = early.replace("in no published version yet", "in no published release yet");
    assert.doesNotMatch(paraphrased, /in no published version yet/);
    const paraphrasedFailures = publishedPackagesFailures(paraphrased, packages, status);
    assert.ok(
      paraphrasedFailures.some((f) => /published at 0\.25\.0/.test(f) && /published on npm at 0\.24\.0/.test(f)),
      paraphrasedFailures.join(" | "),
    );
    const deleted = early.replace(" and in no published version yet", "");
    assert.doesNotMatch(deleted, /in no published version yet/);
    const deletedFailures = publishedPackagesFailures(deleted, packages, status);
    assert.ok(
      deletedFailures.some((f) => /published at 0\.25\.0/.test(f) && /published on npm at 0\.24\.0/.test(f)),
      deletedFailures.join(" | "),
    );
  });

  it("RED: npm serving the prepared version is refused while the draft says that version is not published", () => {
    const drifted = swap(preparedCore, "npm serves those ten at 0.24.0.", "npm serves those ten at 0.25.0.");
    const failures = publishedPackagesFailures(drifted, packages);
    assert.ok(
      failures.some((f) => /npm serves 0\.25\.0/.test(f) && /not a published npm release/.test(f)),
      failures.join(" | "),
    );
  });

  it("RED: the count npm serves is the count STATUS records for that version", () => {
    const drifted = swap(preparedCore, "npm serves those ten at 0.24.0.", "npm serves those nine at 0.24.0.");
    const failures = publishedPackagesFailures(drifted, packages, readFileSync(join(root, "docs", "STATUS.md"), "utf8"));
    assert.ok(
      failures.some((f) => /npm serves those nine at 0\.24\.0/.test(f) && /across all ten packages/.test(f)),
      failures.join(" | "),
    );
  });

  it("RED: the npm count in the Implementation Status paragraph is checked, not only the first one in the document", () => {
    const drifted = swap(
      preparedCore,
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those nine at 0.24.0.",
    );
    const failures = publishedPackagesFailures(drifted, packages, readFileSync(join(root, "docs", "STATUS.md"), "utf8"));
    assert.ok(
      failures.some((f) => /npm serves those nine at 0\.24\.0/.test(f) && /across all ten packages/.test(f)),
      failures.join(" | "),
    );
  });

  it("RED: the npm version in the Implementation Status paragraph is checked against STATUS too", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const unrecorded = swap(
      preparedCore,
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.21.9.",
    );
    assert.ok(
      publishedPackagesFailures(unrecorded, packages, status).some((f) => /STATUS records no publish of 0\.21\.9/.test(f)),
    );
    const prepared = swap(
      preparedCore,
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.25.0.",
    );
    assert.ok(
      publishedPackagesFailures(prepared, packages, status).some((f) => /npm serves 0\.25\.0 while also saying 0\.25\.0 is not a published/.test(f)),
    );
  });

  it("RED: the npm version after a prepared sentence is read whole and must be the one npm serves now", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const from =
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.";
    const prerelease = swap(preparedCore, from, from.replace("ten at 0.24.0.", "ten at 0.24.0-rc.1."));
    assert.ok(
      publishedPackagesFailures(prerelease, packages, status).some((f) => /STATUS records no publish of 0\.24\.0-rc\.1/.test(f)),
    );
    const older = swap(preparedCore, from, from.replace("ten at 0.24.0.", "nine at 0.22.1."));
    assert.ok(
      publishedPackagesFailures(older, packages, status).some((f) => /npm serves 0\.22\.1; STATUS says published on npm at 0\.25\.0/.test(f)),
    );
  });

  it("RED: the npm clause after a prepared sentence is found with a comma or a capital, and its absence is refused", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const from =
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.";
    const comma = swap(preparedCore, from, from.replace("; npm serves those ten", ", npm serves those nine"));
    assert.ok(publishedPackagesFailures(comma, packages, status).some((f) => /npm serves those nine at 0\.24\.0/.test(f)));
    const capital = swap(preparedCore, from, from.replace("; npm serves those ten", "; Npm serves those nine"));
    assert.ok(publishedPackagesFailures(capital, packages, status).some((f) => /serves those nine at 0\.24\.0/.test(f)));
    const dropped = swap(preparedCore, from, from.replace("; npm serves those ten at 0.24.0.", "."));
    assert.ok(
      publishedPackagesFailures(dropped, packages, status).some((f) => /without saying, in that sentence, the version npm serves/.test(f)),
    );
  });

  it("RED: a build or extra part after the npm version, and a prepared sentence in another form, are refused", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const from =
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.";
    for (const odd of ["0.24.0+build.7.", "0.24.0.9."]) {
      const drifted = swap(preparedCore, from, from.replace("0.24.0.", odd));
      assert.ok(
        publishedPackagesFailures(drifted, packages, status).some((f) => /without saying, in that sentence, the version npm serves/.test(f)),
        odd,
      );
    }
    const other = swap(preparedCore, from, `${from} The nine workspace packages are prepared at 0.25.0 as this revision is written.`);
    assert.ok(
      publishedPackagesFailures(other, packages, status).some((f) => /in a form the gate does not check/.test(f)),
    );
  });

  it("RED: a clause that starts with the version, and one with emphasis, are still checked", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const from =
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.";
    for (const extra of ["0.25.0 ships nine workspace packages.", "The nine **workspace** packages are prepared at 0.25.0."]) {
      const drifted = swap(preparedCore, from, `${from} ${extra}`);
      assert.ok(
        publishedPackagesFailures(drifted, packages, status).some((f) => /in a form the gate does not check/.test(f)),
        extra,
      );
    }
  });

  it("RED: a rewritten sentence that counts the packages at this version is refused", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const from =
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.";
    for (const extra of ["The workspace contains nine public packages for 0.25.0.", "Release 0.25.0 publishes 9 packages."]) {
      const drifted = swap(preparedCore, from, `${from} ${extra}`);
      assert.ok(
        publishedPackagesFailures(drifted, packages, status).some((f) => /in a form the gate does not check/.test(f)),
        extra,
      );
    }
  });

  it("RED: the count the private packages sit beside, and a count after the word packages, are checked", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const beside = swap(preparedCore, "sit beside those ten", "sit beside those nine");
    assert.ok(publishedPackagesFailures(beside, packages, status).some((f) => /sit beside those nine/.test(f)));
    const from =
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.";
    const after = swap(preparedCore, from, `${from} The number of public packages remains at nine for 0.25.0.`);
    assert.ok(publishedPackagesFailures(after, packages, status).some((f) => /in a form the gate does not check/.test(f)));
  });

  it("RED: any number in a clause that names the packages at this version makes it a count the gate checks", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const from =
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.";
    for (const extra of [
      "Of the packages in this workspace, nine are public in 0.25.0.",
      "The public package count for 0.25.0 remains at nine.",
    ]) {
      const drifted = swap(preparedCore, from, `${from} ${extra}`);
      assert.ok(publishedPackagesFailures(drifted, packages, status).some((f) => /in a form the gate does not check/.test(f)), extra);
    }
  });

  it("RED: the prepared count in the change log sentence is checked, not only the one in Implementation Status", () => {
    const drifted = swap(
      preparedCore,
      "The ten workspace packages are prepared at 0.25.0",
      "The nine workspace packages are prepared at 0.25.0",
    );
    const failures = publishedPackagesFailures(drifted, packages, readFileSync(join(root, "docs", "STATUS.md"), "utf8"));
    assert.ok(
      failures.some((f) => /says nine workspace packages are prepared at 0\.25\.0/.test(f)),
      failures.join(" | "),
    );
  });

  it("RED: the version the draft says npm serves must be the one STATUS names, or after the publish the one STATUS says answered until then", () => {
    const drifted = swap(preparedCore, "npm serves those ten at 0.24.0.", "npm serves those ten at 0.18.0.");
    const failures = publishedPackagesFailures(drifted, packages, preReleaseStatus);
    assert.ok(
      failures.some((f) => /npm serves 0\.18\.0/.test(f) && /published on npm at 0\.24\.0/.test(f)),
      failures.join(" | "),
    );

    // After the publish, STATUS names the prepared version, and the version the
    // draft says npm serves has to be the one a STATUS paragraph says an
    // installed package answered until then.
    const afterDrift = publishedPackagesFailures(drifted, packages, postReleaseStatus);
    assert.ok(
      afterDrift.some((f) => /npm serves 0\.18\.0/.test(f) && /answered until 0\.25\.0/.test(f)),
      afterDrift.join(" | "),
    );
    const otherSuccessor = postReleaseStatus.replace("answered until 0.25.0.", "answered until 0.19.1.");
    assert.notEqual(otherSuccessor, postReleaseStatus);
    const otherFailures = publishedPackagesFailures(preparedCore, packages, otherSuccessor);
    assert.ok(
      otherFailures.some((f) => /npm serves 0\.24\.0/.test(f) && /answered until 0\.25\.0/.test(f)),
      otherFailures.join(" | "),
    );
    const longer = postReleaseStatus.replace("answered until 0.25.0.", "answered until 0.25.01.");
    assert.notEqual(longer, postReleaseStatus);
    assert.ok(
      publishedPackagesFailures(preparedCore, packages, longer).some((f) => /answered until 0\.25\.0/.test(f)),
      "a longer version that starts with the prepared one was taken for it",
    );
    const build = postReleaseStatus.replace("answered until 0.25.0.", "answered until 0.25.0+build.1.");
    assert.notEqual(build, postReleaseStatus);
    assert.ok(
      publishedPackagesFailures(preparedCore, packages, build).some((f) => /answered until 0\.25\.0/.test(f)),
      "a version with build metadata was taken for the prepared one",
    );
    const mirror = postReleaseStatus.replace(
      "`0.24.0` is published on npm across all ten packages",
      "`0.24.0` is published on npm-mirror across all ten packages",
    );
    assert.notEqual(mirror, postReleaseStatus);
    assert.ok(
      publishedPackagesFailures(preparedCore, packages, mirror).some((f) => /answered until 0\.25\.0/.test(f)),
      "a paragraph that does not say npm was taken for the record",
    );
    const notOpening = postReleaseStatus.replace(
      "`0.24.0` is published on npm across all ten packages",
      "No longer true: `0.24.0` is published on npm across all ten packages",
    );
    assert.notEqual(notOpening, postReleaseStatus);
    assert.ok(
      publishedPackagesFailures(preparedCore, packages, notOpening).some((f) => /answered until 0\.25\.0/.test(f)),
      "a sentence that does not open its paragraph was taken for the record",
    );
    const heading = postReleaseStatus.replace(
      "installed package answered until 0.25.0. It comes out of a line-by-line review.",
      "installed package previously answered.\n# An installed package answered until 0.25.0.",
    );
    assert.notEqual(heading, postReleaseStatus);
    assert.ok(
      publishedPackagesFailures(preparedCore, packages, heading).some((f) => /answered until 0\.25\.0/.test(f)),
      "a line run into the paragraph after its sentence was taken for the record",
    );
    const split = postReleaseStatus.replace(
      "installed package answered until 0.25.0. It comes out of a line-by-line review.",
      "installed package answered.\n\nIt was what an installed package answered until 0.25.0.",
    );
    assert.notEqual(split, postReleaseStatus);
    assert.match(split, /answered until 0\.25\.0/);
    const splitFailures = publishedPackagesFailures(preparedCore, packages, split);
    assert.ok(
      splitFailures.some((f) => /npm serves 0\.24\.0/.test(f) && /answered until 0\.25\.0/.test(f)),
      splitFailures.join(" | "),
    );
  });

  it("RED: a count that does not match the public packages is caught", () => {
    const extra = [...packages, { name: "@cedulon/extra", version: packages.find((p) => !p.private)!.version, private: false }];
    const failures = publishedPackagesFailures(core, extra);
    assert.ok(failures.some((f) => /says \w+ published workspace packages; the workspace has \d+ public ones/.test(f)), failures.join(" | "));
    const made = packages.map((p) => (p.private ? { ...p, private: false } : p));
    assert.ok(publishedPackagesFailures(core, made).some((f) => f.includes("public ones")));
  });

  it("RED: a version that does not match the public packages is caught", () => {
    const bumped = packages.map((p) => ({ ...p, version: p.private ? p.version : "9.9.9" }));
    const failures = publishedPackagesFailures(core, bumped);
    assert.ok(failures.some((f) => f.endsWith("the public workspace packages are at 9.9.9")), failures.join(" | "));
  });

  it("RED: a sentence that names a version but no count is caught", () => {
    const drifted = swap(
      preparedCore,
      "and the ten workspace packages are prepared at 0.25.0 as this revision is written and are not a published npm release; npm serves those ten at 0.24.0.",
      "and the workspace publishes 0.13.1 as this revision is written.",
    );
    assert.deepEqual(publishedPackagesFailures(drifted, packages), [
      "the core document does not say how many workspace packages are published at which version",
    ]);
  });
});

describe("gatedSettle is not the path with no policy engine", () => {
  it("the living core document does not put gatedSettle in that sentence", () => {
    assert.deepEqual(settleEngineFailures(core), []);
  });

  it("RED: the old sentence is caught", () => {
    const drifted =
      "The reference audit, and `gatedSettle` called with no policy engine, can settle a payment without a Decision Token.";
    assert.equal(settleEngineFailures(drifted).length, 1);
  });
});

describe("a literal JSON null in a manifest body differs from the payload", () => {
  it("the living core document does not say that null does not verify", () => {
    assert.deepEqual(literalJsonNullFailures(core), []);
  });

  it("RED: the old sentence pattern is caught", () => {
    const drifted = `${core}\n\nA literal JSON null in the presented object does not verify.\n`;
    const failures = literalJsonNullFailures(drifted);
    assert.ok(failures.some((f) => /does not verify/.test(f)), failures.join(" | "));
  });
});
