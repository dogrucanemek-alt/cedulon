import { strict as assert } from "node:assert";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { draftRevision, identityHits } from "../scripts/draft-identity-guard.ts";
import {
  companionDraftPaths,
  core00FamilyPaths,
  latestDraftPath,
  latestDraftRevision,
  livingCoreDraftPath,
  sideDraftPaths,
} from "../scripts/latest-draft.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
// The draft under guard is the newest revision in the tree; the computation
// is shared so one new revision moves every guard that reads "the draft".
const LATEST = latestDraftRevision(join(root, "spec"));
const DRAFT = latestDraftPath(root);

/**
 * One Markdown section: its heading line up to the next heading of the same
 * or a higher level. `title` is matched without its `{#anchor}`, ignoring case.
 */
function headingSection(md: string, level: number, title: string): string | undefined {
  const lines = md.split(/\r?\n/);
  const escaped = title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const head = new RegExp(`^#{${level}} ${escaped}(?: \\{#[^}]*\\})?\\s*$`, "i");
  const starts = lines.flatMap((l, i) => (head.test(l) ? [i] : []));
  if (starts.length !== 1) return undefined;
  const start = starts[0];
  let end = start + 1;
  while (end < lines.length) {
    const m = /^(#+) /.exec(lines[end]);
    if (m && m[1].length <= level) break;
    end += 1;
  }
  return lines.slice(start, end).join("\n");
}

const CODE = "`([a-z0-9]+(?:-[a-z0-9]+)+)`";
/** How a note's prose states a refusal name. */
const REFUSAL_PHRASES = [
  new RegExp(`\\brefused as ${CODE}`, "g"),
  new RegExp(`\\bor as ${CODE}`, "g"),
  new RegExp(`\\bMUST return ${CODE}`, "g"),
  new RegExp(`\\bis ${CODE}\\.`, "g"),
  new RegExp(`${CODE} stays its own refusal`, "g"),
];
/** How a note's prose states a finding or warning the verifier reports. */
const REPORT_PHRASES = [
  new RegExp(`\\bMUST report ${CODE}`, "g"),
  new RegExp(`\\baudit reports ${CODE}`, "g"),
  new RegExp(`\\bMUST warn ${CODE}`, "g"),
  new RegExp(`\\bMUST be the finding ${CODE}`, "g"),
];

function phraseNames(text: string, phrases: readonly RegExp[]): Set<string> {
  const flat = text.replace(/\s+/g, " ");
  const out = new Set<string>();
  for (const re of phrases) {
    for (const m of flat.matchAll(re)) out.add(m[1]);
  }
  return out;
}

/** The first-column codes of every table in a note section, by the table's first header cell. */
function tableCodes(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let header: string | undefined;
  let rows: string[] = [];
  for (const line of [...text.split(/\r?\n/), ""]) {
    if (!line.startsWith("|")) {
      if (header !== undefined) out.set(header, rows);
      header = undefined;
      rows = [];
      continue;
    }
    const first = line.split("|")[1].trim();
    if (header === undefined) {
      header = first;
    } else if (!/^-+$/.test(first)) {
      const m = /^`([a-z0-9]+(?:-[a-z0-9]+)+)`$/.exec(first);
      assert.ok(m, `table "${header}": first cell is not one code: ${line}`);
      rows.push(m[1]);
    }
  }
  return out;
}

/** A content type as a whole token: `application/cedulon-kem-key` is not found inside `...-kem-key-status`. */
function hasContentType(text: string, cty: string): boolean {
  return new RegExp(`${cty.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}(?![a-z0-9+-])`).test(text);
}

/**
 * The record families the living core draft specifies, each from its note.
 * `prose` maps a note heading to the draft subsection that carries the names
 * stated under it (`null`: anywhere in the family's section); `records` maps
 * each content type to the draft subsection of its record.
 */
const RECORD_FAMILIES = [
  {
    title: "Erasure Record",
    note: "erasure-record.md",
    prose: { Record: null, "What may be erased": null } as Record<string, string | null>,
    tables: undefined,
    records: { "application/cedulon-erasure-record": null } as Record<string, string | null>,
    refusals: 4,
    reported: 5,
  },
  {
    title: "Dispute Records",
    note: "disclosure-record.md",
    prose: {
      "Dispute opening": "Dispute opening",
      "Disclosure record": "Disclosure record",
      "Recipient retention statement": "Recipient retention statement",
      "Hybrid opening and retention statement": null,
    } as Record<string, string | null>,
    tables: undefined,
    records: {
      "application/cedulon-dispute-opening": "Dispute opening",
      "application/cedulon-disclosure-record": "Disclosure record",
      "application/cedulon-recipient-retention": "Recipient retention statement",
    } as Record<string, string | null>,
    refusals: 24,
    reported: 2,
  },
  {
    title: "Sealed Disclosure",
    note: "disclosure-encryption.md",
    prose: {} as Record<string, string | null>,
    tables: { heading: "Named refusals", codes: "Code", causes: "Cause passed on", counts: [35, 16] },
    records: {
      "application/cedulon-sealed-disclosure": null,
      "application/cedulon-kem-key": "KEM key statement",
      "application/cedulon-kem-key-status": "KEM key status",
      "application/cedulon-kem-key-pop": "Proof of possession",
    } as Record<string, string | null>,
    refusals: 49,
    reported: 0,
  },
];

/** The pq-hybrid revision that specifies the hybrid records and the `interop/pq/v2` vectors. */
const PQ_HYBRID_02 = join(root, "spec", "draft-dogru-cedulon-pq-hybrid-02.md");
const V2 = join(root, "interop", "pq", "v2");

/**
 * Each record pq-hybrid-02 makes hybrid: the draft subsection that specifies
 * it (`section` and `title`), the content types it names there, and the
 * `interop/pq/v2` directory whose committed files state its refusals.
 */
const PQ_HYBRID_02_RECORDS = [
  { section: "Hybrid Records", title: "Dispute opening", dir: "dispute-opening", types: ["application/cedulon-dispute-opening"] },
  { section: "Hybrid Records", title: "Recipient retention statement", dir: "recipient-retention", types: ["application/cedulon-recipient-retention"] },
  { section: "Hybrid Records", title: "Trade manifest", dir: "manifest", types: ["application/cedulon-manifest+cbor"] },
  { section: "Hybrid Records", title: "Decision record", dir: "decision-record", types: ["application/cedulon-decision-record+cbor"] },
  { section: "Hybrid Records", title: "Rail extract", dir: "rail-extract", types: ["application/cedulon-rail-extract+json"] },
  { section: "Hybrid Records", title: "Effect extract", dir: "effect-extract", types: ["application/cedulon-effect-extract+json"] },
  { section: "Hybrid Records", title: "Payee countersignature", dir: "countersign", types: ["application/cedulon-countersign+cbor"] },
  { section: "Hybrid Records", title: "Witness inclusion envelope", dir: "inclusion", types: ["application/cedulon-inclusion+cbor"] },
  { section: "Hybrid Holder Key", title: "Verification", dir: "blinded-holder", types: ["application/kb+cwt"] },
];

/** Every refusal code and non-empty detail the committed files of one `v2` record directory state. */
function v2Refusals(dir: string): string[] {
  const names = new Set<string>();
  for (const file of readdirSync(join(V2, dir)).sort()) {
    const expected = JSON.parse(readFileSync(join(V2, dir, file), "utf8")).expected;
    if (expected.verdict !== "refused") continue;
    names.add(expected.code);
    if (typeof expected.detail === "string" && expected.detail !== "") names.add(expected.detail);
  }
  return [...names].sort();
}

/** The number of files under one directory, at any depth. */
function fileCount(dir: string): number {
  return readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).length;
}

function readPqHybrid02(): string {
  assert.ok(existsSync(PQ_HYBRID_02), "spec/draft-dogru-cedulon-pq-hybrid-02.md is missing");
  return readFileSync(PQ_HYBRID_02, "utf8");
}

describe("draft identity", () => {
  it("RED then GREEN: a -03 that still says This -02 is refused", () => {
    const probe = [
      "---",
      "docname: draft-dogru-cedulon-03",
      "---",
      "This -02 does not claim IETF consensus.",
      "later revisions (-03 or later), written with the same discipline as this -02.",
    ].join("\n");
    const red = identityHits(probe);
    assert.ok(
      red.some((h) => h.why.includes("calls itself -02")),
      `expected a hit on This -02, got ${JSON.stringify(red)}`,
    );
    assert.ok(
      red.some((h) => h.why.includes("later revision of itself")),
      `expected Evolution to treat -03 as future work, got ${JSON.stringify(red)}`,
    );

    const green = identityHits(
      ["---", "docname: draft-dogru-cedulon-03", "---", "This -03 does not claim IETF consensus.", "-02 stated a rule."].join(
        "\n",
      ),
    );
    assert.deepEqual(green, [], JSON.stringify(green));
  });

  it("the submitted draft's docname matches the voice of the document", () => {
    const md = readFileSync(DRAFT, "utf8");
    assert.equal(draftRevision(md), LATEST, "docname disagrees with the filename");
    const hits = identityHits(md);
    assert.deepEqual(
      hits,
      [],
      hits.map((h) => `${h.line}: ${h.why} :: ${h.text}`).join("\n"),
    );
  });

  it("RED then GREEN: a named-series -00 that still says This -10 is refused", () => {
    const probe = [
      "---",
      "docname: draft-dogru-cedulon-core-00",
      "---",
      "This -10 is not an IETF working-group item.",
    ].join("\n");
    const red = identityHits(probe);
    assert.ok(
      red.some((h) => h.why.includes("calls itself -10")),
      `expected a hit on This -10, got ${JSON.stringify(red)}`,
    );
    const green = identityHits(
      ["---", "docname: draft-dogru-cedulon-core-00", "---", "This -00 is not an IETF working-group item."].join("\n"),
    );
    assert.deepEqual(green, [], JSON.stringify(green));
  });

  it("each -00 family document's docname matches the voice of the document", () => {
    for (const path of core00FamilyPaths(root)) {
      const md = readFileSync(path, "utf8");
      const hits = identityHits(md);
      assert.ok(draftRevision(md), `${path} has no parseable docname`);
      assert.deepEqual(
        hits,
        [],
        hits.map((h) => `${path}:${h.line}: ${h.why} :: ${h.text}`).join("\n"),
      );
    }
  });

  it("each side draft's docname matches the voice of the document", () => {
    const paths = sideDraftPaths(root);
    assert.ok(paths.length > 0, "expected at least the resolution draft under spec/");
    for (const path of paths) {
      const md = readFileSync(path, "utf8");
      const hits = identityHits(md);
      assert.ok(draftRevision(md), `${path} has no parseable docname`);
      assert.deepEqual(
        hits,
        [],
        hits.map((h) => `${path}:${h.line}: ${h.why} :: ${h.text}`).join("\n"),
      );
    }
  });

  it("the living core draft has a section, the content type and every refusal name of each record family's note", () => {
    const md = readFileSync(livingCoreDraftPath(root), "utf8");
    const problems: string[] = [];
    for (const family of RECORD_FAMILIES) {
      const note = readFileSync(join(root, "spec", "notes", family.note), "utf8");
      const noteTypes = new Set([...note.matchAll(/application\/cedulon-[a-z0-9-]+(?![a-z0-9+-])/g)].map((m) => m[0]));
      assert.deepEqual([...noteTypes].sort(), Object.keys(family.records).sort(), `${family.note}: content types`);

      // Names the note states, each with the draft section that must carry it.
      const refusals = new Map<string, Set<string | null>>();
      const reported = new Map<string, Set<string | null>>();
      const place = (into: Map<string, Set<string | null>>, name: string, where: string | null) => {
        const at = into.get(name) ?? new Set<string | null>();
        at.add(where);
        into.set(name, at);
      };
      for (const [heading, where] of Object.entries(family.prose)) {
        const text = headingSection(note, 2, heading);
        assert.ok(text, `${family.note}: no "## ${heading}"`);
        for (const n of phraseNames(text, REFUSAL_PHRASES)) place(refusals, n, where);
        for (const n of phraseNames(text, REPORT_PHRASES)) place(reported, n, where);
      }
      if (family.tables) {
        const text = headingSection(note, 2, family.tables.heading);
        assert.ok(text, `${family.note}: no "## ${family.tables.heading}"`);
        const tables = tableCodes(text);
        const codes = tables.get(family.tables.codes) ?? [];
        const causes = tables.get(family.tables.causes) ?? [];
        assert.deepEqual([codes.length, causes.length], family.tables.counts, `${family.note}: table rows`);
        for (const n of [...codes, ...causes]) place(refusals, n, null);
      }
      assert.equal(refusals.size, family.refusals, `${family.note}: refusal names ${[...refusals.keys()].join(", ")}`);
      assert.equal(reported.size, family.reported, `${family.note}: reported names ${[...reported.keys()].join(", ")}`);

      const section = headingSection(md, 1, family.title);
      if (!section) {
        problems.push(`no "# ${family.title}" section`);
        continue;
      }
      const sub = (where: string | null): string | undefined =>
        where === null ? section : headingSection(section, 2, where);
      for (const [cty, where] of Object.entries(family.records)) {
        const text = sub(where);
        if (!text) problems.push(`${family.title}: no "## ${where}" subsection`);
        else if (!hasContentType(text, cty)) problems.push(`${family.title} / ${where ?? family.title}: no ${cty}`);
      }
      for (const [kind, names] of [["refusal", refusals], ["finding or warning", reported]] as const) {
        for (const [name, places] of names) {
          for (const where of places) {
            const text = sub(where);
            if (text && !text.includes(`\`${name}\``)) {
              problems.push(`${family.title} / ${where ?? family.title}: ${kind} \`${name}\` missing`);
            }
          }
        }
      }
    }
    assert.deepEqual(problems, [], problems.join("\n"));
  });

  it("the pq-hybrid companion's newest revision is -02, and its docname matches the voice of the document", () => {
    const newest = companionDraftPaths(root).filter((p) => /draft-dogru-cedulon-pq-hybrid-\d+\.md$/.test(p));
    assert.deepEqual(newest.map((p) => basename(p)), ["draft-dogru-cedulon-pq-hybrid-02.md"]);
    const md = readFileSync(newest[0]!, "utf8");
    assert.equal(draftRevision(md), "02", "docname disagrees with the filename");
    const hits = identityHits(md);
    assert.deepEqual(hits, [], hits.map((h) => `${h.line}: ${h.why} :: ${h.text}`).join("\n"));
  });

  it("pq-hybrid-02 has a section, the content type and every refusal of the v2 files of each hybrid record", () => {
    const md = readPqHybrid02();
    const problems: string[] = [];
    for (const record of PQ_HYBRID_02_RECORDS) {
      const refusals = v2Refusals(record.dir);
      assert.ok(refusals.length > 0, `interop/pq/v2/${record.dir} states no refusal`);
      const section = headingSection(md, 1, record.section);
      const text = section === undefined ? undefined : headingSection(section, 2, record.title);
      if (!text) {
        problems.push(`no "# ${record.section}" / "## ${record.title}"`);
        continue;
      }
      for (const cty of record.types) {
        if (!hasContentType(text, cty)) problems.push(`${record.title}: no ${cty}`);
      }
      for (const name of refusals) {
        if (!text.includes(`\`${name}\``)) problems.push(`${record.title}: \`${name}\` of interop/pq/v2/${record.dir} missing`);
      }
    }
    assert.deepEqual(problems, [], problems.join("\n"));
  });

  it("pq-hybrid-02 states the file count of each interop/pq/v2 directory and of the whole tree as measured", () => {
    const md = readPqHybrid02();
    const section = headingSection(md, 2, "The v2 vectors");
    assert.ok(section, 'no "## The v2 vectors" section');
    const stated = new Map<string, number>();
    for (const line of section.split(/\r?\n/)) {
      const m = /^\| `([a-z0-9-]+)\/` \|.*\| (\d+) \|$/.exec(line);
      if (m) stated.set(m[1]!, Number(m[2]));
    }
    const measured = new Map<string, number>();
    for (const entry of readdirSync(V2, { withFileTypes: true })) {
      if (entry.isDirectory()) measured.set(entry.name, fileCount(join(V2, entry.name)));
    }
    assert.deepEqual([...stated.entries()].sort(), [...measured.entries()].sort());
    const total = [...section.replace(/\s+/g, " ").matchAll(/\binterop\/pq\/v2` holds (\d+) files\b/g)].map((m) => Number(m[1]));
    assert.deepEqual(total, [fileCount(V2)], "the stated total of interop/pq/v2");
  });

  it("pq-hybrid-02 asks IANA for a CWT claim label, TBD, and states that the implementation reads -71101 only", () => {
    const md = readPqHybrid02();
    const iana = headingSection(md, 1, "IANA Considerations");
    assert.ok(iana, 'no "# IANA Considerations" section');
    const flat = iana.replace(/\s+/g, " ");
    assert.equal(flat.includes("no IANA actions"), false, "the IANA section still asks for nothing");
    for (const phrase of ["CBOR Web Token (CWT) Claims", "Claim Key: TBD", "-71101", "{{RFC8392}}"]) {
      assert.ok(flat.includes(phrase), `the IANA section does not say ${phrase}`);
    }
    const status = headingSection(md, 1, "Implementation Status");
    assert.ok(status, 'no "# Implementation Status" section');
    assert.ok(status.replace(/\s+/g, " ").includes("reads claim -71101 only"), "Implementation Status does not say the implementation reads -71101 only");
  });
});
