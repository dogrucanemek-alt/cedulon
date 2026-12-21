/**
 * A posted Internet-Draft revision is frozen. Its .txt and .md source in spec/
 * must stay byte for byte what was posted; a change belongs in the next
 * revision's file. spec/submitted-drafts.sha256 lists every posted revision; a
 * new posting adds its lines there. `npm run check:posted-drafts` compares
 * the list with the IETF datatracker.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { compare, isOurDraft, listedRevisions, parseManifest, postedRevisions } from "../scripts/posted-drafts-check.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const spec = join(root, "spec");

// Hashed with LF line ends: a checkout under core.autocrlf=true writes CR LF into
// spec/, which has no .gitattributes rule. A CR stored in the repository itself is
// refused by the CRLF guard (scripts/crlf-guard.ts), which reads the index; a NUL
// would make that guard skip the file, so a posted file may hold none.
function lfHash(path: string): string {
  const text = readFileSync(path).toString("latin1").replace(/\r\n/g, "\n");
  return createHash("sha256").update(Buffer.from(text, "latin1")).digest("hex");
}

function listed() {
  const parsed = parseManifest(readFileSync(join(spec, "submitted-drafts.sha256"), "utf8"));
  assert.deepEqual(parsed.errors, []);
  assert.ok(parsed.entries.length > 0);
  return parsed.entries;
}

describe("posted drafts are frozen", () => {
  it("every listed file exists and has the hash it was posted with", () => {
    for (const entry of listed()) {
      const path = join(spec, entry.file);
      assert.ok(existsSync(path), `${entry.file} is listed as posted but missing`);
      assert.equal(readFileSync(path).includes(0), false, `${entry.file} holds a NUL byte, which the CRLF guard would skip`);
      assert.equal(lfHash(path), entry.hash, `${entry.file} changed after it was posted; edit the next revision instead`);
    }
  });

  it("every posted revision (a draft .txt) and its .md are listed", () => {
    const files = new Set(listed().map((e) => e.file));
    for (const name of readdirSync(spec)) {
      if (!/^draft-.*\.txt$/.test(name)) continue;
      assert.ok(files.has(name), `${name} is not in spec/submitted-drafts.sha256`);
      const md = name.replace(/\.txt$/, ".md");
      assert.ok(existsSync(join(spec, md)), `${name} is posted but its source ${md} is missing`);
      assert.ok(files.has(md), `${md} is not in spec/submitted-drafts.sha256`);
    }
  });

  it("each family's posted revisions run from -00 without a gap, and a working copy follows the newest one", () => {
    const posted = new Map<string, Set<number>>();
    for (const e of listed()) {
      if (e.kind !== "txt") continue;
      if (!posted.has(e.draft)) posted.set(e.draft, new Set());
      posted.get(e.draft)!.add(e.rev);
    }
    for (const [family, revisions] of posted) {
      const newest = Math.max(...revisions);
      for (let rev = 0; rev <= newest; rev += 1) {
        assert.ok(revisions.has(rev), `${family}-${String(rev).padStart(2, "0")} is missing from the posted list`);
      }
    }
    // A revision opened but not posted (a .md with no .txt) comes right after the
    // newest posted one of its family, so removing that one with its lines is seen.
    for (const name of readdirSync(spec)) {
      const match = name.match(/^(draft-.+)-(\d{2})\.md$/);
      if (!match || existsSync(join(spec, name.replace(/\.md$/, ".txt")))) continue;
      const rev = Number(match[2]);
      if (rev === 0) continue;
      const revisions = posted.get(match[1]);
      assert.ok(revisions, `${name} is a working copy of a family with no posted revision listed`);
      assert.equal(Math.max(...revisions), rev - 1, `${name} does not follow the newest posted revision of its family`);
    }
  });
});

describe("the pq-hybrid working copy", () => {
  it("pq-hybrid-02 has its source and no archive text, is not listed as posted, and follows the posted -01", () => {
    const files = new Set(listed().map((e) => e.file));
    assert.ok(existsSync(join(spec, "draft-dogru-cedulon-pq-hybrid-02.md")), "spec/draft-dogru-cedulon-pq-hybrid-02.md is missing");
    assert.equal(existsSync(join(spec, "draft-dogru-cedulon-pq-hybrid-02.txt")), false, "pq-hybrid-02 carries an archive text, which means posted");
    assert.equal(files.has("draft-dogru-cedulon-pq-hybrid-02.md"), false, "pq-hybrid-02 is listed as posted");
    for (const posted of ["draft-dogru-cedulon-pq-hybrid-01.txt", "draft-dogru-cedulon-pq-hybrid-01.md"]) {
      assert.ok(files.has(posted), `${posted} is not listed as posted`);
    }
  });
});

describe("the datatracker comparison (no network)", () => {
  const h = "0".repeat(64);
  const sample = [
    `${h}  draft-dogru-cedulon-alpha-00.txt`,
    `${h}  draft-dogru-cedulon-alpha-00.md`,
    `${h}  draft-dogru-cedulon-alpha-01.txt`,
    `${h}  draft-dogru-cedulon-alpha-01.md`,
  ].join("\n");

  it("names a posted revision missing from the list and a listed one never posted", () => {
    const parsed = parseManifest(sample);
    assert.deepEqual(parsed.errors, []);
    const revs = listedRevisions(parsed.entries);
    assert.deepEqual(compare(new Map([["draft-dogru-cedulon-alpha", 1]]), revs), []);
    assert.deepEqual(compare(new Map([["draft-dogru-cedulon-alpha", 2]]), revs), [
      "draft-dogru-cedulon-alpha-02 is posted but not listed with its .txt and .md",
    ]);
    assert.deepEqual(compare(new Map([["draft-dogru-cedulon-alpha", 0]]), revs), [
      "draft-dogru-cedulon-alpha-01 is listed but the datatracker has no such revision",
    ]);
    assert.deepEqual(compare(new Map([["draft-dogru-cedulon-beta", 0]]), revs), [
      "draft-dogru-cedulon-beta-00 is posted but not listed with its .txt and .md",
      "draft-dogru-cedulon-alpha-00 is listed but the datatracker has no such revision",
      "draft-dogru-cedulon-alpha-01 is listed but the datatracker has no such revision",
    ]);
  });

  it("refuses by name what it cannot hold: a three-digit revision, a neighbour's name, a malformed line", () => {
    const fromApi = postedRevisions([
      { name: "draft-dogru-cedulon-alpha", rev: "01" },
      { name: "draft-dogru-cedulon-gamma", rev: "100" },
      { name: "draft-dogru-cedulonx", rev: "00" },
      { name: "draft-dogru-cedulon-delta", rev: 10 },
      { name: "draft-dogru-cedulon-epsilon", rev: ["10"] },
      { name: "draft-dogru-cedulon-alpha", rev: "02" },
    ]);
    assert.deepEqual([...fromApi.posted.keys()], ["draft-dogru-cedulon-alpha"]);
    assert.deepEqual(fromApi.errors, [
      'draft-dogru-cedulon-gamma has revision "100" on the datatracker, which this list cannot hold',
      "draft-dogru-cedulon-delta has revision 10 on the datatracker, which this list cannot hold",
      'draft-dogru-cedulon-epsilon has revision ["10"] on the datatracker, which this list cannot hold',
      "draft-dogru-cedulon-alpha appears twice in the datatracker answer",
    ]);
    const bad = parseManifest(
      [`${h}  draft-dogru-cedulon-core-100.md`, `${h}  draft-dogru-cedulonx-00.txt`, `${h} draft-dogru-cedulon-alpha-00.txt`].join("\n"),
    );
    assert.equal(bad.entries.length, 0);
    assert.equal(bad.errors.length, 3);
  });

  it("treats draft-dogru-cose-slh-dsa-256s as ours", () => {
    assert.equal(isOurDraft("draft-dogru-cose-slh-dsa-256s"), true);
  });

  it("parses a list that holds the COSE SLH-DSA 256s -00 .txt and .md lines", () => {
    const parsed = parseManifest(
      [`${h}  draft-dogru-cose-slh-dsa-256s-00.txt`, `${h}  draft-dogru-cose-slh-dsa-256s-00.md`].join("\n"),
    );
    assert.deepEqual(parsed.errors, []);
    assert.deepEqual(
      parsed.entries.map((e) => e.file),
      ["draft-dogru-cose-slh-dsa-256s-00.txt", "draft-dogru-cose-slh-dsa-256s-00.md"],
    );
  });

  it("keeps draft-dogru-cose-slh-dsa-256s from a datatracker answer", () => {
    const fromApi = postedRevisions([{ name: "draft-dogru-cose-slh-dsa-256s", rev: "00" }]);
    assert.deepEqual([...fromApi.posted.entries()], [["draft-dogru-cose-slh-dsa-256s", 0]]);
    assert.deepEqual(fromApi.errors, []);
  });

  it("names a posted COSE SLH-DSA 256s revision missing from the list", () => {
    const parsed = parseManifest(sample);
    assert.deepEqual(parsed.errors, []);
    const revs = listedRevisions(parsed.entries);
    assert.deepEqual(compare(new Map([["draft-dogru-cose-slh-dsa-256s", 0]]), revs), [
      "draft-dogru-cose-slh-dsa-256s-00 is posted but not listed with its .txt and .md",
      "draft-dogru-cedulon-alpha-00 is listed but the datatracker has no such revision",
      "draft-dogru-cedulon-alpha-01 is listed but the datatracker has no such revision",
    ]);
  });

  it("names a listed COSE SLH-DSA 256s revision the datatracker has not posted", () => {
    const listed = listedRevisions([
      { hash: h, file: "draft-dogru-cedulon-alpha-00.txt", draft: "draft-dogru-cedulon-alpha", rev: 0, kind: "txt" },
      { hash: h, file: "draft-dogru-cedulon-alpha-00.md", draft: "draft-dogru-cedulon-alpha", rev: 0, kind: "md" },
      { hash: h, file: "draft-dogru-cedulon-alpha-01.txt", draft: "draft-dogru-cedulon-alpha", rev: 1, kind: "txt" },
      { hash: h, file: "draft-dogru-cedulon-alpha-01.md", draft: "draft-dogru-cedulon-alpha", rev: 1, kind: "md" },
      { hash: h, file: "draft-dogru-cose-slh-dsa-256s-00.txt", draft: "draft-dogru-cose-slh-dsa-256s", rev: 0, kind: "txt" },
      { hash: h, file: "draft-dogru-cose-slh-dsa-256s-00.md", draft: "draft-dogru-cose-slh-dsa-256s", rev: 0, kind: "md" },
    ]);
    assert.deepEqual(compare(new Map([["draft-dogru-cedulon-alpha", 1]]), listed), [
      "draft-dogru-cose-slh-dsa-256s-00 is listed but the datatracker has no such revision",
    ]);
  });

  it("refuses draft-dogru-cose-slh-dsa-256sx in the list", () => {
    const bad = parseManifest(`${h}  draft-dogru-cose-slh-dsa-256sx-00.txt`);
    assert.equal(bad.entries.length, 0);
    assert.equal(bad.errors.length, 1);
  });

  it("refuses draft-dogru-cose-slh-dsa-256s-extra in the list", () => {
    const bad = parseManifest(`${h}  draft-dogru-cose-slh-dsa-256s-extra-00.txt`);
    assert.equal(bad.entries.length, 0);
    assert.equal(bad.errors.length, 1);
  });

  it("refuses draft-dogru-cose in the list", () => {
    const bad = parseManifest(`${h}  draft-dogru-cose-00.txt`);
    assert.equal(bad.entries.length, 0);
    assert.equal(bad.errors.length, 1);
  });

  it("filters draft-dogru-cose-slh-dsa-256sx from a datatracker answer", () => {
    const fromApi = postedRevisions([{ name: "draft-dogru-cose-slh-dsa-256sx", rev: "00" }]);
    assert.deepEqual([...fromApi.posted.keys()], []);
    assert.deepEqual(fromApi.errors, []);
  });

  it("filters draft-dogru-cose-slh-dsa-256s-extra from a datatracker answer", () => {
    const fromApi = postedRevisions([{ name: "draft-dogru-cose-slh-dsa-256s-extra", rev: "00" }]);
    assert.deepEqual([...fromApi.posted.keys()], []);
    assert.deepEqual(fromApi.errors, []);
  });

  it("filters draft-dogru-cose from a datatracker answer", () => {
    const fromApi = postedRevisions([{ name: "draft-dogru-cose", rev: "00" }]);
    assert.deepEqual([...fromApi.posted.keys()], []);
    assert.deepEqual(fromApi.errors, []);
  });
});
