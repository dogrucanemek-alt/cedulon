/**
 * The SLH-DSA section of pq-hybrid-02 against the one list of `slh-` details
 * in the code: `SLH_DETAILS` of `@cedulon/cose`, read at run time from the
 * built package. The package sources are read only to show that no `slh-`
 * string is built or named outside that list.
 */
import { strict as assert } from "node:assert";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import * as cose from "@cedulon/cose";
import { SLH_DSA_KINDS } from "../packages/cose/dist/pq-spki.js";
import { SLH_PAIR } from "../packages/cose/dist/slh-cose.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const PQ_HYBRID_02 = join(root, "spec", "draft-dogru-cedulon-pq-hybrid-02.md");
/** The title of the pq-hybrid-02 section that specifies the optional SLH-DSA checkpoint signature. */
const SLH_SECTION = "Optional SLH-DSA Checkpoint Signature";
/** The shape of an SLH-DSA detail name. */
const DETAIL = /^slh-[a-z0-9]+(?:-[a-z0-9]+)*$/;
/** Where the list is declared, and its name. */
const LIST_SOURCE = "packages/cose/src/slh-details.ts";
const LIST_NAME = "SLH_DETAILS";
/** The codes of a hybrid verification result (`HybridVerifyResult`). */
const RESULT_CODES = new Set([
  "hybrid-policy-invalid",
  "hybrid-pin-invalid",
  "pq-unsupported-runtime",
  "pq-signature-missing",
  "pq-suite-mismatch",
  "pq-signature-bad",
  "issuer-key-mismatch",
  "classic-signature-bad",
]);

type Details = Readonly<Record<string, string | null>>;

/** `SLH_DETAILS` of the built package, taken from the namespace so that a build without it fails these tests only. */
function slhDetails(): Details {
  const value = (cose as Record<string, unknown>)[LIST_NAME];
  assert.ok(value !== null && typeof value === "object", `@cedulon/cose exports no ${LIST_NAME}`);
  return value as Details;
}

type Source = { readonly path: string; readonly text: string };

/** Every TypeScript source under `packages/<name>/src`, as repository-relative paths with `/`. */
function packageSources(): Source[] {
  const out: Source[] = [];
  const packages = join(root, "packages");
  for (const pkg of readdirSync(packages, { withFileTypes: true })) {
    if (!pkg.isDirectory()) continue;
    const src = join(packages, pkg.name, "src");
    let entries: string[];
    try {
      entries = readdirSync(src, { recursive: true, encoding: "utf8" });
    } catch {
      continue;
    }
    for (const entry of entries.sort()) {
      if (!entry.endsWith(".ts")) continue;
      const path = join(src, entry);
      out.push({ path: relative(root, path).replace(/\\/g, "/"), text: readFileSync(path, "utf8") });
    }
  }
  return out;
}

function parse(source: Source): ts.SourceFile {
  return ts.createSourceFile(source.path, source.text, ts.ScriptTarget.Latest, true);
}

/** Visits `node` and its descendants, except the subtree of `skip`. */
function walk(node: ts.Node, visit: (node: ts.Node) => void, skip?: ts.Node): void {
  if (node === skip) return;
  visit(node);
  node.forEachChild((child) => walk(child, visit, skip));
}

/** The initializer of the one top-level declaration of the list in its source. */
function listDeclaration(file: ts.SourceFile): ts.Expression {
  const found: ts.Expression[] = [];
  walk(file, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === LIST_NAME && node.initializer) {
      found.push(node.initializer);
    }
  });
  assert.equal(found.length, 1, `${file.fileName}: no single declaration of ${LIST_NAME}`);
  return found[0]!;
}

/** The property names of the object literal in `init`, through `Object.freeze(...)`, `as`, `satisfies` and parentheses. */
function literalKeys(init: ts.Expression): string[] {
  let node: ts.Expression = init;
  for (;;) {
    if (ts.isCallExpression(node) && node.arguments.length === 1) node = node.arguments[0]!;
    else if (ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isParenthesizedExpression(node)) node = node.expression;
    else break;
  }
  assert.ok(ts.isObjectLiteralExpression(node), `${LIST_NAME} is not an object literal`);
  return node.properties.map((p) => {
    assert.ok(ts.isPropertyAssignment(p) && ts.isStringLiteral(p.name), `${LIST_NAME}: ${p.getText()} is not a "name": code entry`);
    return p.name.text;
  });
}

/** True when the string token `node` is joined to other text: a part or a substitution of a template, an operand of `+` or `+=`, or the object of a property or element access. */
function joined(node: ts.Node): boolean {
  let at: ts.Node = node;
  while (
    ts.isParenthesizedExpression(at.parent) ||
    ts.isAsExpression(at.parent) ||
    ts.isSatisfiesExpression(at.parent) ||
    ts.isNonNullExpression(at.parent)
  ) {
    at = at.parent;
  }
  const parent = at.parent;
  if (ts.isTemplateSpan(parent)) return true;
  if (ts.isBinaryExpression(parent)) {
    const op = parent.operatorToken.kind;
    return op === ts.SyntaxKind.PlusToken || op === ts.SyntaxKind.PlusEqualsToken;
  }
  return (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === at;
}

/**
 * Each string token of `sources` that builds or names an `slh-` string that
 * `listed` does not hold, as `file:line text`. A string token is a string
 * literal, a template without substitutions, or a part of a template (in an
 * expression or a type). A token that contains `slh-`, in any case, passes
 * only as a whole literal that `listed` holds and that is not joined to other
 * text; a module specifier passes. A token that ends with the word `slh` (not
 * a name such as `checkpointSlh`) fails where it is joined. The declaration of
 * `SLH_DETAILS` in its source is not read.
 */
function unlistedSlhStrings(sources: readonly Source[], listed: ReadonlySet<string>): string[] {
  const out: string[] = [];
  for (const source of sources) {
    const file = parse(source);
    const skip = source.path === LIST_SOURCE ? listDeclaration(file) : undefined;
    walk(
      file,
      (node) => {
        const whole = ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);
        const part = ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node);
        if (!whole && !part) return;
        const text = node.text;
        if ((ts.isImportDeclaration(node.parent) || ts.isExportDeclaration(node.parent)) && node.parent.moduleSpecifier === node) return;
        const isJoined = part || joined(node);
        const bad = /slh-/i.test(text) ? isJoined || !listed.has(text) : /(?:^|[^a-z0-9])slh$/i.test(text) && isJoined;
        if (!bad) return;
        const line = file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
        out.push(`${source.path}:${line} ${node.getText(file)}`);
      },
      skip,
    );
  }
  return out;
}

/** One Markdown section: its heading line up to the next heading of the same or a higher level. */
function headingSection(md: string, level: number, title: string): string | undefined {
  const lines = md.split(/\r?\n/);
  const escaped = title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const head = new RegExp(`^#{${level}} ${escaped}(?: \\{#[^}]*\\})?\\s*$`, "i");
  const starts = lines.flatMap((l, i) => (head.test(l) ? [i] : []));
  if (starts.length !== 1) return undefined;
  const start = starts[0]!;
  let end = start + 1;
  while (end < lines.length) {
    const m = /^(#+) /.exec(lines[end]!);
    if (m && m[1]!.length <= level) break;
    end += 1;
  }
  return lines.slice(start, end).join("\n");
}

/** The normative text: the middle of the kramdown-rfc source, without the abstract and the back matter. */
function middle(md: string): string {
  const start = md.indexOf("\n--- middle\n");
  const end = md.indexOf("\n--- back\n");
  assert.ok(start >= 0 && end > start, "no --- middle ... --- back in pq-hybrid-02");
  return md.slice(start, end);
}

function slhSection(): string {
  // spec/ is checked out with the platform's line endings; a Windows checkout has CRLF.
  const section = headingSection(middle(readFileSync(PQ_HYBRID_02, "utf8").replace(/\r\n/g, "\n")), 1, SLH_SECTION);
  assert.ok(section, `no "# ${SLH_SECTION}" between --- middle and --- back`);
  return section;
}

/** The contents of the code spans of `text`. */
function codeSpans(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]!);
}

function cells(row: string): string[] {
  return row.split("|").slice(1, -1).map((cell) => cell.trim());
}

type Pairing = { readonly detail: string; readonly code: string; readonly row: string };

/**
 * The rows of each table of `text` that has a `Code` and a `Detail` column:
 * each `slh-` detail of a Detail cell with the code of its Code cell. A row
 * with a detail whose Code cell does not hold exactly one code span is a
 * problem.
 */
function tablePairings(text: string): { pairs: Pairing[]; problems: string[] } {
  const lines = text.split("\n");
  const pairs: Pairing[] = [];
  const problems: string[] = [];
  let i = 0;
  while (i < lines.length) {
    if (!lines[i]!.startsWith("|")) {
      i += 1;
      continue;
    }
    const table: string[] = [];
    while (i < lines.length && lines[i]!.startsWith("|")) table.push(lines[i++]!);
    const header = cells(table[0]!);
    const codeAt = header.indexOf("Code");
    const detailAt = header.indexOf("Detail");
    if (codeAt < 0 || detailAt < 0) continue;
    for (const row of table.slice(2)) {
      const cell = cells(row);
      const details = codeSpans(cell[detailAt] ?? "").filter((span) => DETAIL.test(span));
      if (details.length === 0) continue;
      const codes = codeSpans(cell[codeAt] ?? "");
      if (codes.length !== 1) {
        problems.push(`${row}: the Code cell does not hold one code`);
        continue;
      }
      for (const detail of details) pairs.push({ detail, code: codes[0]!, row });
    }
  }
  return { pairs, problems };
}

/**
 * What the tables of `text` get wrong against `details`: a detail that the
 * list lacks or pairs with another code, a row without one code, and a
 * detail with a code that no table pairs.
 */
function pairingProblems(text: string, details: Details): string[] {
  const { pairs, problems } = tablePairings(text);
  const out = [...problems];
  for (const { detail, code, row } of pairs) {
    if (!Object.hasOwn(details, detail)) out.push(`${detail}: not in ${LIST_NAME} (${row})`);
    else if (details[detail] !== code) out.push(`${detail}: ${code} in the table, ${String(details[detail])} in ${LIST_NAME}`);
  }
  const paired = new Set(pairs.map((p) => p.detail));
  for (const [detail, code] of Object.entries(details)) {
    if (code !== null && !paired.has(detail)) out.push(`${detail}: no table pairs it with ${code}`);
  }
  return out;
}

describe("the slh- details of the code are the one list SLH_DETAILS", () => {
  it("lists each detail by its name with a code of the hybrid verifier, or with none when it is only thrown, and is frozen", () => {
    const details = slhDetails();
    assert.ok(Object.isFrozen(details), `${LIST_NAME} is not frozen`);
    for (const [detail, code] of Object.entries(details)) {
      assert.match(detail, DETAIL);
      assert.ok(code === null || RESULT_CODES.has(code), `${detail}: ${String(code)} is not a result code`);
    }
    const expected: Array<[string, string | null]> = [
      ["slh-members", "pq-suite-mismatch"],
      ["slh-absent", "pq-signature-missing"],
      ["slh-hex-too-long", "pq-signature-bad"],
      ["slh-hex-not-lowercase", "pq-signature-bad"],
      ["slh-cbor-trailing", "pq-signature-bad"],
      ["slh-cose-protected-header", "pq-signature-bad"],
      ["slh-pair-digest", "pq-suite-mismatch"],
      ["slh-kid", "issuer-key-mismatch"],
      ["slh-verify", "pq-signature-bad"],
      ["slh-duplicate", "pq-suite-mismatch"],
      ["slh-config", "hybrid-policy-invalid"],
      ["slh-spki-type", "hybrid-pin-invalid"],
      ["slh-runtime", "pq-unsupported-runtime"],
      ["slh-signer-failed", null],
    ];
    for (const [detail, code] of expected) assert.equal(details[detail], code, detail);
    for (const name of ["slh-dsa-sha2-256s", "slh-dsa-shake-256s", "slh-cbor-not-map", "slh-hex"]) {
      assert.equal(Object.hasOwn(details, name), false, `${name} is not a detail`);
    }
  });

  it("the S2 to S4 details are slh- before each name readHex and the S4 decoder can return; slh-cbor-not-map is not one", () => {
    const details = slhDetails();
    const decoder = (cose as Record<string, unknown>).NAMED_DECODE_REFUSALS as ReadonlySet<string>;
    assert.ok(decoder instanceof Set, "@cedulon/cose exports no NAMED_DECODE_REFUSALS");
    // S2 and S3: the too-long name that readSlhObject passes, and readHex's own names.
    const hex = ["hex-too-long", "hex-odd", "hex-not-lowercase", "hex-not-hex"];
    // S4: openCose decodes octets, so the hex names are not its own, and it
    // never decodes the payload, so cbor-not-map is never its result; a
    // protected header that is not a map is cose-protected-header.
    const s4 = [...decoder].filter((name) => /^(?:cbor|cose)-/.test(name) && name !== "cbor-not-map");
    assert.ok(decoder.has("cbor-not-map") && decoder.has("cose-protected-header"));
    const listedDecode = Object.keys(details).filter((d) => /^slh-(?:hex|cbor|cose)-/.test(d) && d !== "slh-hex-type");
    assert.deepEqual(listedDecode.sort(), [...hex, ...s4].map((name) => `slh-${name}`).sort());
  });

  it("the package sources build no slh- string and name none outside SLH_DETAILS, other than the SLH-DSA parameter set names and cedulon-slh-pair", () => {
    const details = slhDetails();
    const sources = packageSources();
    const declared = sources.filter((s) => s.path === LIST_SOURCE);
    assert.equal(declared.length, 1, `${LIST_SOURCE} is not a package source`);
    assert.deepEqual(literalKeys(listDeclaration(parse(declared[0]!))), Object.keys(details), `the built ${LIST_NAME} is not the source's`);
    const found = unlistedSlhStrings(sources, new Set([...Object.keys(details), ...SLH_DSA_KINDS, SLH_PAIR]));
    assert.deepEqual(found, [], found.join("\n"));
  });

  it("edge cases: a detail built by +, +=, a template, a method or a split prefix, or an unlisted literal is found; a whole listed literal, a parameter set name, the binding label, a member name and a module path pass", () => {
    const listed = new Set(["slh-verify", "slh-kid", ...SLH_DSA_KINDS, SLH_PAIR]);
    const refused = [
      'export const a = fail("pq-signature-bad", "slh-" + "sample");',
      "export const b = (x: { detail: string }) => `slh-${x.detail}`;",
      'export const c = "slh-verify" + "x";',
      'export const d = `${"slh-verify"}x`;',
      'export const e = "slh-verify".concat("x");',
      'export const f = "SLH-" + "sample";',
      'export const g = fail("pq-signature-bad", "slh-sample");',
      'export const h = "slh" + "-sample";',
      'let i = "x"; i += ("slh-verify");',
      'export const j = ("slh-" as string) + "x";',
      "export type K = `slh-${string}`;",
    ];
    const passed = [
      'export const l = fail("pq-signature-bad", "slh-verify");',
      'export const m = "slh-dsa-sha2-256s";',
      'import { n } from "./slh-cose.ts";',
      'export type O = "slh-verify" | "slh-kid";',
      'export const p = members.get("slh");',
      'export const q = `${at}].checkpointSlh`;',
      'export const r = "cedulon-slh-pair";',
    ];
    const probe = (texts: string[], tag: string): Source[] => texts.map((text, at) => ({ path: `packages/probe/src/${tag}${at}.ts`, text }));
    const found = unlistedSlhStrings([...probe(refused, "refused"), ...probe(passed, "passed")], listed);
    const files = [...new Set(found.map((line) => line.slice(0, line.indexOf(":"))))];
    assert.deepEqual(files, refused.map((_, at) => `packages/probe/src/refused${at}.ts`), found.join("\n"));
  });
});

describe("pq-hybrid-02 specifies the optional SLH-DSA checkpoint signature with the details of SLH_DETAILS", () => {
  it("the normative text has the SLH-DSA section, and it names cedulon-slh-pair, -65537 and -65538", () => {
    const section = slhSection();
    assert.ok(section.includes("`cedulon-slh-pair`"), "the section does not name cedulon-slh-pair");
    for (const alg of ["-65537", "-65538"]) {
      assert.ok(new RegExp(`(?<![0-9])${alg}(?![0-9])`).test(section), `the section does not name ${alg}`);
    }
  });

  it("the section names every detail of SLH_DETAILS", () => {
    const named = new Set(codeSpans(slhSection()));
    const missing = Object.keys(slhDetails()).filter((detail) => !named.has(detail));
    assert.deepEqual(missing, []);
  });

  it("every slh- detail the section names is in SLH_DETAILS", () => {
    const details = slhDetails();
    const kinds = new Set<string>(SLH_DSA_KINDS);
    const unlisted = [...new Set(codeSpans(slhSection()))].filter((span) => DETAIL.test(span) && !kinds.has(span) && !Object.hasOwn(details, span));
    assert.deepEqual(unlisted, []);
  });

  it("the section's tables pair each detail with the code SLH_DETAILS gives, and pair every detail that has a code", () => {
    const problems = pairingProblems(slhSection(), slhDetails());
    assert.deepEqual(problems, [], problems.join("\n"));
  });

  it("the section says the signer throws each detail that SLH_DETAILS gives no code", () => {
    const section = slhSection();
    const thrown = Object.entries(slhDetails()).filter(([, code]) => code === null).map(([detail]) => detail);
    assert.deepEqual(thrown, ["slh-signer-failed"]);
    for (const detail of thrown) assert.match(section, new RegExp(`throws\\s+\`${detail}\``), `the section does not say ${detail} is thrown`);
  });

  it("edge cases: the table reader finds a detail paired with another code, a row without one code, an unlisted detail, and a detail no table pairs", () => {
    const details: Details = { "slh-kid": "issuer-key-mismatch", "slh-verify": "pq-signature-bad", "slh-alg": "pq-suite-mismatch", "slh-thrown": null };
    const good = [
      "| Step | Check | Code | Detail |",
      "|---|---|---|---|",
      "| S6 | no key | `issuer-key-mismatch` | `slh-kid` |",
      "| S9 | fails | `pq-signature-bad` | `slh-verify` |",
      "| S5 | alg | `pq-suite-mismatch` | `slh-alg` |",
      "",
      "| Finding | Code | Detail |",
      "|---|---|---|",
      "| refused | that refusal's code | that refusal's detail |",
    ].join("\n");
    assert.deepEqual(pairingProblems(good, details), []);
    const bad = [
      "| Step | Check | Code | Detail |",
      "|---|---|---|---|",
      "| S6 | no key | `pq-suite-mismatch` | `slh-kid` |",
      "| S9 | fails | `pq-signature-bad` or `pq-suite-mismatch` | `slh-verify` |",
      "| S4 | decode | `pq-signature-bad` | `slh-sample` |",
    ].join("\n");
    assert.deepEqual(pairingProblems(bad, details), [
      "| S9 | fails | `pq-signature-bad` or `pq-suite-mismatch` | `slh-verify` |: the Code cell does not hold one code",
      "slh-kid: pq-suite-mismatch in the table, issuer-key-mismatch in SLH_DETAILS",
      "slh-sample: not in SLH_DETAILS (| S4 | decode | `pq-signature-bad` | `slh-sample` |)",
      "slh-verify: no table pairs it with pq-signature-bad",
      "slh-alg: no table pairs it with pq-suite-mismatch",
    ]);
  });
});
