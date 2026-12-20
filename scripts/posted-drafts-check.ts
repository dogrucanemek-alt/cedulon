/**
 * Compares spec/submitted-drafts.sha256 with the IETF datatracker, the record
 * of what was posted. The freeze test (tests/submitted-drafts.test.ts) checks
 * the tree against the list; only this check sees a revision removed from the
 * tree together with its lines in the list. It needs the network, so it runs
 * as `npm run check:posted-drafts` and in the release workflow before publish.
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const PREFIX = "draft-dogru-cedulon";
const COSE_SLH_DSA_256S = "draft-dogru-cose-slh-dsa-256s";
const API_CEDULON = `https://datatracker.ietf.org/api/v1/doc/document/?name__startswith=${PREFIX}&format=json&limit=100`;
const API_COSE_SLH_DSA_256S = `https://datatracker.ietf.org/api/v1/doc/document/?name__startswith=${COSE_SLH_DSA_256S}&format=json&limit=100`;

/**
 * Ours: the `draft-dogru-cedulon` family (the base name, or a name that
 * starts with it and a hyphen), and the single name
 * `draft-dogru-cose-slh-dsa-256s`. A neighbour such as
 * `draft-dogru-cose-slh-dsa-256sx` is not ours.
 */
export function isOurDraft(name: string): boolean {
  return name === PREFIX || name.startsWith(`${PREFIX}-`) || name === COSE_SLH_DSA_256S;
}

export type ManifestEntry = { hash: string; file: string; draft: string; rev: number; kind: "txt" | "md" };

/** The one parser of the list. A line that is not a comment, blank or a well-formed entry is an error. */
export function parseManifest(text: string): { entries: ManifestEntry[]; errors: string[] } {
  const entries: ManifestEntry[] = [];
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    if (line === "" || line.startsWith("#")) continue;
    const match = line.match(/^([0-9a-f]{64})  ((draft-[a-z0-9-]+?)-(\d{2})\.(txt|md))$/);
    if (!match || !isOurDraft(match[3])) {
      errors.push(`malformed list line: ${line}`);
      continue;
    }
    if (seen.has(match[2])) errors.push(`listed twice: ${match[2]}`);
    seen.add(match[2]);
    entries.push({ hash: match[1], file: match[2], draft: match[3], rev: Number(match[4]), kind: match[5] as "txt" | "md" });
  }
  return { entries, errors };
}

export function listedRevisions(entries: ManifestEntry[]): Map<string, Map<number, Set<string>>> {
  const out = new Map<string, Map<number, Set<string>>>();
  for (const e of entries) {
    if (!out.has(e.draft)) out.set(e.draft, new Map());
    const revs = out.get(e.draft)!;
    if (!revs.has(e.rev)) revs.set(e.rev, new Set());
    revs.get(e.rev)!.add(e.kind);
  }
  return out;
}

/** The datatracker answer as name -> newest revision; a document of ours with a revision that is not two digits is an error. */
export function postedRevisions(objects: Array<{ name: unknown; rev: unknown }>): { posted: Map<string, number>; errors: string[] } {
  const posted = new Map<string, number>();
  const errors: string[] = [];
  for (const doc of objects) {
    if (typeof doc.name !== "string") {
      errors.push(`a datatracker document has a name that is not text: ${JSON.stringify(doc.name)}`);
      continue;
    }
    if (!isOurDraft(doc.name)) continue;
    if (typeof doc.rev !== "string" || !/^\d{2}$/.test(doc.rev)) {
      errors.push(`${doc.name} has revision ${JSON.stringify(doc.rev)} on the datatracker, which this list cannot hold`);
      continue;
    }
    if (posted.has(doc.name)) {
      errors.push(`${doc.name} appears twice in the datatracker answer`);
      continue;
    }
    posted.set(doc.name, Number(doc.rev));
  }
  return { posted, errors };
}

export function compare(posted: Map<string, number>, listed: Map<string, Map<number, Set<string>>>): string[] {
  const problems: string[] = [];
  for (const [name, newest] of posted) {
    const revs = listed.get(name);
    for (let rev = 0; rev <= newest; rev += 1) {
      const kinds = revs?.get(rev);
      const id = `${name}-${String(rev).padStart(2, "0")}`;
      if (!kinds?.has("txt") || !kinds.has("md")) problems.push(`${id} is posted but not listed with its .txt and .md`);
    }
  }
  for (const [name, revs] of listed) {
    const newest = posted.get(name);
    for (const rev of revs.keys()) {
      if (newest === undefined || rev > newest) {
        problems.push(`${name}-${String(rev).padStart(2, "0")} is listed but the datatracker has no such revision`);
      }
    }
  }
  return problems;
}

async function fetchQuery(api: string): Promise<Array<{ name: unknown; rev: unknown }>> {
  const objects: Array<{ name: unknown; rev: unknown }> = [];
  let url: string | null = api;
  let total: number | undefined;
  for (let page = 0; url !== null; page += 1) {
    if (page >= 20) throw new Error("datatracker answer has more pages than expected");
    const res = await fetch(url, { headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(`datatracker answered ${res.status}`);
    const body = (await res.json()) as { meta: { total_count: number; next: string | null }; objects: Array<{ name: unknown; rev: unknown }> };
    if (!Number.isSafeInteger(body.meta?.total_count) || body.meta.total_count < 0) throw new Error("datatracker page has no valid total_count");
    if (total === undefined) total = body.meta.total_count;
    else if (body.meta.total_count !== total) throw new Error("datatracker total changed between pages");
    objects.push(...body.objects);
    url = body.meta.next ? new URL(body.meta.next, api).href : null;
  }
  if (objects.length !== total) throw new Error("datatracker list was cut short");
  return objects;
}

async function fetchAll(): Promise<Array<{ name: unknown; rev: unknown }>> {
  const cedulon = await fetchQuery(API_CEDULON);
  const cose = await fetchQuery(API_COSE_SLH_DSA_256S);
  return [...cedulon, ...cose];
}

async function main(): Promise<void> {
  const fromApi = postedRevisions(await fetchAll());
  const parsed = parseManifest(readFileSync(join(root, "spec", "submitted-drafts.sha256"), "utf8"));
  const problems = [...fromApi.errors, ...parsed.errors, ...compare(fromApi.posted, listedRevisions(parsed.entries))];
  for (const p of problems) console.error(`posted-drafts: ${p}`);
  console.log(`posted-drafts: ${fromApi.posted.size} drafts on the datatracker, ${problems.length} problem(s)`);
  if (problems.length > 0) process.exit(1);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch((err: unknown) => {
    console.error(`posted-drafts: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  });
}
