/**
 * Compares every classic `auditWindows(input)` call of the test files on this
 * tree with the tag `v0.23.0`.
 *
 * Call sites: found with the TypeScript checker in `tests/*.test.ts`
 * (`scanSources`). A call site is a call of the classic `auditWindows` or
 * `formatWindows` of `@cedulon/audit` under any name the checker resolves: the
 * imported name or an alias of it, wherever the import stands, a destructured
 * name or its default value, a member of the namespace (`m.auditWindows`,
 * `m["auditWindows"]`, also of a cast or of `await import(...)`), a local
 * constant holding one, a name or namespace of a module under `tests/` that
 * re-exports or holds one, each with parentheses, casts and `!` around it. A
 * name in a string or a comment is not a call, `auditWindowsHybrid` is another
 * function, and the modules under `tests/` other than `tests/*.test.ts` are
 * not test files: a call made in one of them is an unresolved access. Any
 * other use of the two functions or of a namespace holding one (passed on,
 * `.call`, a computed member, the namespace spread) is an unresolved access,
 * named in the output, and fails the run;
 * `typeof`, `in`, `Object.keys` and `Object.hasOwn` read no callable value and
 * are listed as inspections. A call made in another process (a test that
 * spawns a script) is outside this comparison.
 *
 * Inputs: each test file with an `auditWindows` call site runs twice,
 * unchanged, under `audit-windows-v0230-child.ts`: once on this tree, once on
 * the tag. The same builder code therefore builds each input once per
 * release, with that release's `@cedulon/cose` (its `createHybridPolicy`,
 * `pemSigner`, `pemPqSigner`), and getters, proxies, prototypes and read
 * counters are made fresh in each run. The tag's run replays the key pairs,
 * random bytes, times and signatures of this tree's run, so both runs present
 * the same key material, signed bytes and times. A value the tag's run makes
 * fresh, or one that a run cannot record, fails the run; the values of the
 * ML-DSA-87 sign probe of `@cedulon/cose`, which never leave the probe, are
 * counted apart.
 *
 * Compared, for each case (call site, test, ordinal): a returned report on
 * one release and a thrown exception on the other is a difference. Two
 * exceptions: name, code and exact message. Two reports: the whole report,
 * with its key order and value types (`ok`, `guarantee`, `summary`,
 * `resolved`, the findings and warnings with their codes, ids, windows and
 * details, every window report in full), and `formatWindows` of the report,
 * byte for byte; `formatWindows` must give text on both releases, a throw on
 * either is a difference. There is no allowed difference. A case that ran on
 * one release only is a difference.
 *
 * Inventory (`tests/fixtures/audit-windows-v0230-inventory.json`): every call
 * site with the cases of a full run on a runtime with ML-DSA-87, each marked
 * by whether a run with the test files' runtime probe forced off reaches it
 * (`needs: "pq"` when it does not). Its call sites must equal the ones found;
 * a run must reach exactly its cases, on this tree and on the tag. On a
 * runtime without ML-DSA-87 (without `CEDULON_REQUIRE_PQ=1`), or with
 * `--simulate-no-pq`, a case marked `needs: "pq"` is skipped and counted; any
 * other lost case fails the run. `--write-inventory` (the npm script
 * `inventory:audit-windows-v0230`) writes it from a full run that passes, in
 * which every run without ML-DSA-87 exits 0 with no failing test and a
 * record. It lists the cases removed from the old inventory, the cases added
 * and the cases whose ML-DSA-87 need changed, and refuses to write a removed
 * case or a changed need unless `--accept-removed` is given.
 *
 * Run after `npm run build:packages`:
 *
 *   node --experimental-strip-types tests/helpers/audit-windows-v0230.ts [--tree <dir>] [--keep] [--file <name>]...
 *     [--inventory <path>] [--simulate-no-pq] [--write-inventory [--accept-removed]]
 *
 * Without `--tree`, the tag is extracted and built once, as in
 * `audit-compat-v0230.ts`. `--file` limits the run to the named test files.
 * Exit 0 when every case of the inventory was compared with no difference.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { PQ_RUNTIME } from "../pq-fixtures.ts";
import type { CallRecord, ChildConfig, ChildRecord, Encoded, Outcome, Redirect } from "./audit-windows-v0230-child.ts";
import { TAG, extractTag, removeTag, root } from "./v0230-tree.ts";

// --- call sites ------------------------------------------------------------------

export const CALLEES = ["auditWindows", "formatWindows"] as const;
export type Callee = (typeof CALLEES)[number];
const isCallee = (text: string): text is Callee => (CALLEES as readonly string[]).includes(text);

/** A call of the classic `auditWindows` or `formatWindows`, at the position a stack frame of the call names. */
export type CallSite = { file: string; line: number; column: number; callee: Callee; text: string };
/** A use of one of the two functions, or of the `@cedulon/audit` namespace, that is not a call site. */
export type UnresolvedAccess = { file: string; line: number; column: number; callee: Callee | "namespace"; text: string; reason: string };
/**
 * `unresolved` fails the run. `inspections` are uses that read no value
 * through which a function could be called (`typeof auditWindows`,
 * `name in ns`, `Object.keys(ns)`, `Object.hasOwn(ns, name)`, a bare
 * `await import(...)` statement); they are listed and do not fail it.
 */
export type CallSiteScan = { sites: CallSite[]; unresolved: UnresolvedAccess[]; inspections: UnresolvedAccess[] };

/** Global functions that return only names or a boolean for an object, never one of its values. */
const INSPECTIONS = new Map([
  ["Object", ["keys", "hasOwn", "getOwnPropertyNames"]],
  ["Reflect", ["ownKeys", "has"]],
]);

const AUDIT_ENTRY = "packages/audit/src/index.ts";
const posix = (path: string): string => path.replaceAll("\\", "/");

function compilerOptions(): ts.CompilerOptions {
  const read = ts.readConfigFile(join(root, "tsconfig.json"), ts.sys.readFile);
  if (read.error !== undefined) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, "\n"));
  return ts.parseJsonConfigFileContent(read.config, ts.sys, root).options;
}

/** Parentheses, casts and `!` around an expression; none of them changes the value. */
function isWrapper(node: ts.Node): node is ts.ParenthesizedExpression | ts.AsExpression | ts.TypeAssertion | ts.NonNullExpression | ts.SatisfiesExpression {
  return (
    ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isSatisfiesExpression(node)
  );
}

function unwrap(expression: ts.Expression): ts.Expression {
  let inner = expression;
  while (isWrapper(inner)) inner = inner.expression;
  return inner;
}

/** The outermost expression that is `node` with only wrappers around it. */
function outermost(node: ts.Expression): ts.Expression {
  let outer = node;
  while (isWrapper(outer.parent)) outer = outer.parent;
  return outer;
}

function inTypePosition(node: ts.Node): boolean {
  for (let at: ts.Node | undefined = node.parent; at !== undefined && !ts.isSourceFile(at); at = at.parent) {
    if (ts.isTypeNode(at)) return true;
    if (ts.isStatement(at)) return false;
  }
  return false;
}

/**
 * The position a stack frame names for a call: the called name of an
 * identifier or property access (type stripping turns `f!(x)` into `f (x)`),
 * otherwise the opening parenthesis of the arguments.
 */
function framePosition(call: ts.CallExpression, source: ts.SourceFile): number {
  let callee: ts.Expression = call.expression;
  while (ts.isNonNullExpression(callee)) callee = callee.expression;
  if (ts.isIdentifier(callee)) return callee.getStart(source);
  if (ts.isPropertyAccessExpression(callee)) return callee.name.getStart(source);
  return call.arguments.pos - 1;
}

/**
 * The call sites of the classic `auditWindows` and `formatWindows` of
 * `@cedulon/audit` in `files` (paths under the root), found with the
 * TypeScript checker. Every identifier and member name is resolved to its
 * symbol, wherever its import stands: an import under another name, a
 * destructured name or its default value, a member of the namespace
 * (`m.auditWindows`, `m["auditWindows"]`, also after a cast), a local constant
 * holding one of them, each with parentheses, casts and `!` around it, also
 * through a helper module that re-exports or holds one. Every other use of the
 * two functions or of a namespace holding one (passed as a value, `.call`, a
 * computed member, the namespace spread or passed on) is an unresolved
 * access. The helper modules under `tests/` that the files load are scanned
 * too: a call there, made outside the test files, is an unresolved access.
 * `sources` adds or replaces file texts.
 */
export function scanSources(sources: Record<string, string>, files: string[] = Object.keys(sources)): CallSiteScan {
  const options = compilerOptions();
  const overlay = new Map(Object.entries(sources).map(([file, text]) => [posix(join(root, file)), text]));
  const host = ts.createCompilerHost(options, true);
  const { getSourceFile, fileExists, readFile } = host;
  host.getSourceFile = (name, language, onError, create) => {
    const text = overlay.get(posix(name));
    return text === undefined ? getSourceFile.call(host, name, language, onError, create) : ts.createSourceFile(name, text, language, true);
  };
  host.fileExists = (name) => overlay.has(posix(name)) || fileExists.call(host, name);
  host.readFile = (name) => overlay.get(posix(name)) ?? readFile.call(host, name);
  // Module resolution looks for the directory of an imported fixture first.
  // Every ancestor directory of each fixture path, as the path itself spells
  // it: "/a/b" on a POSIX root, "C:/a/b" on a Windows drive.
  const overlayDirs = new Set(
    [...overlay.keys()].flatMap((name) => {
      const parts = name.split("/");
      return parts.slice(1, -1).map((_, i) => parts.slice(0, i + 2).join("/"));
    }),
  );
  host.directoryExists = (name) => overlayDirs.has(posix(name).replace(/\/$/, "")) || ts.sys.directoryExists(name);
  const entryPath = posix(join(root, AUDIT_ENTRY));
  const program = ts.createProgram([...files.map((file) => posix(join(root, file))), entryPath], options, host);
  const checker = program.getTypeChecker();
  const entry = program.getSourceFile(entryPath);
  const moduleSymbol = entry === undefined ? undefined : checker.getSymbolAtLocation(entry);
  if (moduleSymbol === undefined) throw new Error(`${AUDIT_ENTRY}: not a module`);

  const resolved = (symbol: ts.Symbol | undefined): ts.Symbol | undefined =>
    symbol !== undefined && (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
  /** The two functions and the names (local, or exported by a helper module) that hold one of them. */
  const functions = new Map<ts.Symbol, Callee>();
  for (const exported of checker.getExportsOfModule(moduleSymbol)) {
    if (isCallee(exported.name)) functions.set(resolved(exported)!, exported.name);
  }
  if (functions.size !== CALLEES.length) throw new Error(`${AUDIT_ENTRY}: exports ${functions.size} of ${CALLEES.join(", ")}`);
  /** The local names that hold a namespace, each with the module it is the namespace of. */
  const localNamespaces = new Map<ts.Symbol, ts.Symbol>();
  /** The exported names of a module that hold one of the two functions. */
  const exportedFunctions = (module: ts.Symbol): Map<string, Callee> => {
    const out = new Map<string, Callee>();
    for (const exported of checker.getExportsOfModule(module)) {
      const callee = functions.get(resolved(exported)!);
      if (callee !== undefined) out.set(exported.name, callee);
    }
    return out;
  };
  /** The module whose namespace `symbol` is: `@cedulon/audit`, a module that exports one of the functions, or a local name for one. */
  const namespaceModule = (symbol: ts.Symbol | undefined): ts.Symbol | undefined => {
    if (symbol === undefined) return undefined;
    if (symbol === moduleSymbol) return symbol;
    const local = localNamespaces.get(symbol);
    if (local !== undefined) return local;
    return (symbol.flags & ts.SymbolFlags.ValueModule) !== 0 && exportedFunctions(symbol).size > 0 ? symbol : undefined;
  };

  const testsDir = `${posix(join(root, "tests"))}/`;
  const given = new Set(files.map((file) => posix(join(root, file))));
  /** The modules under `tests/` that the files load, other than the files themselves. */
  const helpers = program
    .getSourceFiles()
    .map((source) => posix(source.fileName))
    .filter((name) => name.startsWith(testsDir) && !given.has(name) && /\.[cm]?tsx?$/.test(name) && !name.endsWith(".d.ts"))
    .map((name) => name.slice(posix(root).length + 1))
    .sort();

  /** `Object.keys(x)` and the like, with `Object` or `Reflect` the global of the default library. */
  const isInspection = (call: ts.CallExpression): boolean => {
    const callee = unwrap(call.expression);
    if (!ts.isPropertyAccessExpression(callee) || !ts.isIdentifier(callee.expression)) return false;
    if (!(INSPECTIONS.get(callee.expression.text) ?? []).includes(callee.name.text)) return false;
    const declarations = checker.getSymbolAtLocation(callee.expression)?.declarations ?? [];
    return declarations.length > 0 && declarations.every((declaration) => program.isSourceFileDefaultLibrary(declaration.getSourceFile()));
  };
  let grew = false;
  const learnFunction = (symbol: ts.Symbol | undefined, callee: Callee): void => {
    if (symbol === undefined || functions.has(symbol)) return;
    functions.set(symbol, callee);
    grew = true;
  };
  const learnNamespace = (symbol: ts.Symbol | undefined, module: ts.Symbol): void => {
    if (symbol === undefined || localNamespaces.has(symbol)) return;
    localNamespaces.set(symbol, module);
    grew = true;
  };

  /** One pass over one file; `helper` marks a module that is not a test file. */
  const scanFile = (file: string, helper: boolean): CallSiteScan => {
    const source = program.getSourceFile(posix(join(root, file)));
    if (source === undefined) throw new Error(`${file}: not read`);
    const pass: CallSiteScan = { sites: [], unresolved: [], inspections: [] };
    const where = (node: ts.Node) => {
      const at = source.getLineAndCharacterOfPosition(node.getStart(source));
      return { file, line: at.line + 1, column: at.character + 1, text: node.getText(source).split("\n")[0]! };
    };
    /** The namespace module an expression holds, by its symbol or, behind a cast, by its type. */
    const namespaceOf = (expression: ts.Expression): ts.Symbol | undefined => {
      const inner = unwrap(expression);
      const named = ts.isIdentifier(inner) ? namespaceModule(resolved(checker.getSymbolAtLocation(inner))) : undefined;
      return named ?? namespaceModule(resolved(checker.getTypeAtLocation(inner).getSymbol()));
    };
    /** The function a member of a namespace expression names, by the member's symbol or by the namespace's exports. */
    const memberCallee = (member: ts.Node, expression: ts.Expression, name: string): Callee | undefined => {
      const callee = functions.get(resolved(checker.getSymbolAtLocation(member))!);
      if (callee !== undefined) return callee;
      const module = namespaceOf(expression);
      return module === undefined ? undefined : exportedFunctions(module).get(name);
    };
    /** A use of one of the two functions: a call site, a name that holds it, or unresolved. */
    const access = (node: ts.Expression, callee: Callee): void => {
      const outer = outermost(node);
      const parent = outer.parent;
      if (ts.isCallExpression(parent) && parent.expression === outer) {
        const position = source.getLineAndCharacterOfPosition(framePosition(parent, source));
        const site = { file, line: position.line + 1, column: position.character + 1, callee, text: parent.getText(source).split("\n")[0]! };
        if (helper) pass.unresolved.push({ ...site, reason: "called in a module that is not a test file" });
        else pass.sites.push(site);
      } else if ((ts.isVariableDeclaration(parent) || ts.isBindingElement(parent)) && parent.initializer === outer) {
        // `const f = auditWindows`, or a default value: `const { f = auditWindows } = x`.
        if (ts.isIdentifier(parent.name)) learnFunction(checker.getSymbolAtLocation(parent.name), callee);
        else pass.unresolved.push({ ...where(node), callee, reason: "destructured into a pattern" });
      } else if (ts.isExportAssignment(parent) && parent.expression === node) {
        // `export default auditWindows` is an alias, which an importing module resolves like a re-export.
      } else if (ts.isTypeOfExpression(parent)) {
        pass.inspections.push({ ...where(parent), callee, reason: "typeof" });
      } else {
        pass.unresolved.push({ ...where(node), callee, reason: "not called" });
      }
    };
    /** A use of a namespace that holds one of the functions: a member, a local name, a destructuring source, or unresolved. */
    const namespaceUse = (node: ts.Expression, module: ts.Symbol): void => {
      const outer = outermost(node);
      const parent = outer.parent;
      if (ts.isPropertyAccessExpression(parent) && parent.expression === outer) return;
      if (ts.isElementAccessExpression(parent) && parent.expression === outer) {
        if (!ts.isStringLiteralLike(parent.argumentExpression)) {
          pass.unresolved.push({ ...where(parent), callee: "namespace", reason: "a computed member of the @cedulon/audit namespace" });
        }
        return;
      }
      if (ts.isVariableDeclaration(parent) && parent.initializer === outer) {
        if (ts.isIdentifier(parent.name)) learnNamespace(checker.getSymbolAtLocation(parent.name), module);
        return;
      }
      if (inTypePosition(node)) return;
      if (ts.isTypeOfExpression(parent)) {
        pass.inspections.push({ ...where(parent), callee: "namespace", reason: "typeof" });
      } else if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.InKeyword && parent.right === outer) {
        pass.inspections.push({ ...where(parent), callee: "namespace", reason: "a name tested with in" });
      } else if (ts.isCallExpression(parent) && parent.expression !== outer && isInspection(parent)) {
        pass.inspections.push({ ...where(parent), callee: "namespace", reason: `names read with ${unwrap(parent.expression).getText(source)}` });
      } else if (ts.isExpressionStatement(parent)) {
        pass.inspections.push({ ...where(parent), callee: "namespace", reason: "loaded, value not used" });
      } else {
        pass.unresolved.push({ ...where(node), callee: "namespace", reason: "the @cedulon/audit namespace used as a value" });
      }
    };
    const visit = (node: ts.Node): void => {
      if (ts.isIdentifier(node)) {
        identifier(node);
      } else if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.name)) {
        const callee = memberCallee(node.name, node.expression, node.name.text);
        if (callee !== undefined) access(node, callee);
      } else if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
        const callee = memberCallee(node.argumentExpression, node.expression, node.argumentExpression.text);
        if (callee !== undefined) access(node, callee);
      } else if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
        binding(node);
      } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments.length > 0) {
        const module = namespaceModule(resolved(checker.getSymbolAtLocation(node.arguments[0]!)));
        if (module !== undefined) {
          const outer = outermost(node);
          if (ts.isAwaitExpression(outer.parent)) namespaceUse(outer.parent, module);
          else pass.unresolved.push({ ...where(node), callee: "namespace", reason: "the @cedulon/audit module used without await" });
        }
      }
      ts.forEachChild(node, visit);
    };
    const identifier = (node: ts.Identifier): void => {
      const parent = node.parent;
      let symbol: ts.Symbol | undefined;
      if (ts.isShorthandPropertyAssignment(parent) && parent.name === node) {
        symbol = checker.getShorthandAssignmentValueSymbol(parent);
      } else {
        if (ts.isPropertyAccessExpression(parent) && parent.name === node) return;
        if (ts.isQualifiedName(parent) && parent.right === node) return;
        if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) || ts.isImportClause(parent)) return;
        // A bound name and a property name are naming positions; a default value of a binding element is a use.
        if (ts.isBindingElement(parent) && parent.initializer !== node) return;
        // The name of a declaration, a property assignment, a method, a parameter: a naming position, not a use.
        if ((parent as { name?: ts.Node }).name === node) return;
        if (inTypePosition(node)) return;
        symbol = checker.getSymbolAtLocation(node);
      }
      const target = resolved(symbol);
      if (target === undefined) return;
      const callee = functions.get(target);
      if (callee !== undefined) {
        access(node, callee);
        return;
      }
      const module = namespaceModule(target);
      if (module !== undefined) namespaceUse(node, module);
    };
    const binding = (node: ts.BindingElement): void => {
      const pattern = node.parent as ts.ObjectBindingPattern;
      const declaration = pattern.parent;
      const from = ts.isVariableDeclaration(declaration) && declaration.initializer !== undefined ? namespaceOf(declaration.initializer) : undefined;
      if (node.dotDotDotToken !== undefined) {
        if (from !== undefined && ts.isIdentifier(node.name)) learnNamespace(checker.getSymbolAtLocation(node.name), from);
        return;
      }
      const key = node.propertyName ?? node.name;
      if (ts.isComputedPropertyName(key)) {
        if (from !== undefined) pass.unresolved.push({ ...where(key), callee: "namespace", reason: "a computed name destructured from the @cedulon/audit namespace" });
        return;
      }
      const keyText = ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? key.text : undefined;
      if (keyText === undefined) return;
      const member = resolved(checker.getTypeAtLocation(pattern).getProperty(keyText));
      const callee = (member === undefined ? undefined : functions.get(member)) ?? (from === undefined ? undefined : exportedFunctions(from).get(keyText));
      if (callee === undefined) return;
      if (ts.isIdentifier(node.name)) learnFunction(checker.getSymbolAtLocation(node.name), callee);
      else pass.unresolved.push({ ...where(node), callee, reason: "destructured into a pattern" });
    };
    visit(source);
    return pass;
  };

  // A name learned late (a constant declared after a use, a chain of constants, a
  // helper module's export read before the module was scanned) needs another
  // pass over every file; the last pass, which learns nothing new, counts.
  const scanned = [...files.map((file) => ({ file, helper: false })), ...helpers.map((file) => ({ file, helper: true }))];
  let passes: CallSiteScan[] = [];
  do {
    grew = false;
    passes = scanned.map(({ file, helper }) => scanFile(file, helper));
  } while (grew);
  return {
    sites: passes.flatMap((pass) => pass.sites),
    unresolved: passes.flatMap((pass) => pass.unresolved),
    inspections: passes.flatMap((pass) => pass.inspections),
  };
}

/** The classic call sites of one source text (a fixture under a path that need not exist). */
export function callSitesOf(file: string, text: string): CallSite[] {
  return scanSources({ [file]: text }).sites;
}

export type FoundSites = {
  /** The `auditWindows` call sites, by test file name under `tests/`, for the files that have one. */
  files: Map<string, CallSite[]>;
  formatSites: CallSite[];
  unresolved: UnresolvedAccess[];
  inspections: UnresolvedAccess[];
};

/** The call sites of every test file. */
export function callSites(): FoundSites {
  const testFiles = readdirSync(join(root, "tests"))
    .filter((name) => name.endsWith(".test.ts"))
    .sort()
    .map((name) => `tests/${name}`);
  const scan = scanSources({}, testFiles);
  const files = new Map<string, CallSite[]>();
  for (const site of scan.sites) {
    if (site.callee !== "auditWindows") continue;
    const name = site.file.slice("tests/".length);
    files.set(name, [...(files.get(name) ?? []), site]);
  }
  return {
    files,
    formatSites: scan.sites.filter((site) => site.callee === "formatWindows"),
    unresolved: scan.unresolved,
    inspections: scan.inspections,
  };
}

// --- the case inventory ------------------------------------------------------------

/**
 * A case of the inventory: the full name of the running test and the ordinal
 * of the call among that site's calls in that test. `needs` names the
 * runtime the case is reached on only: `pq` when a run with the test files'
 * runtime probe forced off (`--simulate-no-pq`) does not reach it, `no-pq`
 * when only that run does. A case without `needs` is reached on both.
 */
export type InventoryCase = { test: string; ordinal: number; needs?: "pq" | "no-pq" };
export type InventorySite = { site: string; text: string; cases: InventoryCase[] };
export type Inventory = { tag: string; node: string; formatWindowsSites: string[]; sites: InventorySite[] };
export type Runtime = "pq" | "no-pq";

export const INVENTORY = join(root, "tests", "fixtures", "audit-windows-v0230-inventory.json");

export function readInventory(path: string): Inventory {
  return JSON.parse(readFileSync(path, "utf8")) as Inventory;
}

/** One line per site and per case, so that a change to the inventory reads as a line diff. */
function inventoryText(inventory: Inventory): string {
  const sites = inventory.sites.map(
    (site) =>
      `    { "site": ${JSON.stringify(site.site)}, "text": ${JSON.stringify(site.text)}, "cases": [\n` +
      site.cases.map((one) => `      ${JSON.stringify(one)}`).join(",\n") +
      `\n    ] }`,
  );
  return [
    "{",
    `  "tag": ${JSON.stringify(inventory.tag)},`,
    `  "node": ${JSON.stringify(inventory.node)},`,
    `  "formatWindowsSites": [\n${inventory.formatWindowsSites.map((key) => `    ${JSON.stringify(key)}`).join(",\n")}\n  ],`,
    `  "sites": [\n${sites.join(",\n")}\n  ]`,
    "}",
    "",
  ].join("\n");
}

/** The call sites found in the test files that the inventory does not list, then the inventory's sites that are not found. */
export function inventorySiteMismatch(inventory: Inventory, found: FoundSites): string[] {
  const lines: string[] = [];
  const compare = (callee: Callee, sites: CallSite[], listed: Map<string, string>): void => {
    const keys = new Set(sites.map(siteKey));
    for (const site of sites) {
      if (!listed.has(siteKey(site))) lines.push(`  ${siteKey(site)}: ${callee} call site not in the inventory (${site.text})`);
    }
    for (const key of listed.keys()) {
      if (!keys.has(key)) lines.push(`  ${key}: ${callee} call site of the inventory not found in the test files`);
    }
  };
  compare("auditWindows", [...found.files.values()].flat(), new Map(inventory.sites.map((site) => [site.site, site.text])));
  compare("formatWindows", found.formatSites, new Map(inventory.formatWindowsSites.map((key) => [key, key])));
  return lines;
}

const siteKey = (site: CallSite): string => `${site.file}:${site.line}:${site.column}`;
const caseKey = (call: CallRecord): string => `${call.site}\u0000${call.context}\u0000${call.ordinal}`;
const caseName = (call: CallRecord): string => `${call.site} case "${call.context}" #${call.ordinal}`;

function show(value: Encoded | undefined): string {
  const text = JSON.stringify(value) ?? "(absent)";
  return text.length > 160 ? `${text.slice(0, 157)}...` : text;
}

/** The paths at which two encoded values differ, the first `limit` of them. */
function differences(a: Encoded | undefined, b: Encoded | undefined, path: string, out: string[], limit = 5): void {
  if (out.length >= limit) return;
  const object = (v: Encoded | undefined): v is { $o: Array<[string, Encoded]>; $proto?: string } =>
    typeof v === "object" && v !== null && !Array.isArray(v) && "$o" in v;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) out.push(`${path}.length: this tree ${a.length}; ${TAG} ${b.length}`);
    for (let i = 0; i < Math.min(a.length, b.length); i += 1) differences(a[i], b[i], `${path}[${i}]`, out, limit);
    return;
  }
  if (object(a) && object(b)) {
    if (a.$proto !== b.$proto) out.push(`${path} prototype: this tree ${a.$proto ?? "Object"}; ${TAG} ${b.$proto ?? "Object"}`);
    const keysA = a.$o.map(([key]) => key);
    const keysB = b.$o.map(([key]) => key);
    const inB = new Map(b.$o);
    for (const [key, value] of a.$o) {
      if (inB.has(key)) differences(value, inB.get(key), `${path}.${key}`, out, limit);
      else out.push(`${path}.${key}: this tree ${show(value)}; ${TAG} (absent)`);
    }
    for (const [key, value] of b.$o) {
      if (!keysA.includes(key)) out.push(`${path}.${key}: this tree (absent); ${TAG} ${show(value)}`);
    }
    const common = keysA.filter((key) => keysB.includes(key));
    const commonB = keysB.filter((key) => keysA.includes(key));
    if (common.join("\u0000") !== commonB.join("\u0000")) {
      out.push(`${path} key order: this tree ${common.join(",")}; ${TAG} ${commonB.join(",")}`);
    }
    return;
  }
  if (JSON.stringify(a) !== JSON.stringify(b)) out.push(`${path}: this tree ${show(a)}; ${TAG} ${show(b)}`);
}

/** What differs between the two outcomes of one case; empty when they are the same. */
export function compareOutcomes(here: Outcome, tag: Outcome): string[] {
  const out: string[] = [];
  if (here.kind !== tag.kind) {
    const say = (o: Outcome): string => (o.kind === "returned" ? "returned a report" : `threw ${o.name} ${o.message}`);
    return [`outcome: this tree ${say(here)}; ${TAG} ${say(tag)}`];
  }
  if (here.kind === "thrown" && tag.kind === "thrown") {
    for (const field of ["name", "code", "message"] as const) {
      if (here[field] !== tag[field]) out.push(`thrown ${field}: this tree ${JSON.stringify(here[field])}; ${TAG} ${JSON.stringify(tag[field])}`);
    }
    return out;
  }
  if (here.kind === "returned" && tag.kind === "returned") {
    differences(here.report, tag.report, "report", out);
    // A returned report has a text on both releases; a throw from either is a difference, two equal throws too.
    if (!("text" in here.format) || !("text" in tag.format)) {
      const say = (format: { text: string } | { thrown: string }): string => ("text" in format ? "gave text" : `threw ${JSON.stringify(format.thrown)}`);
      out.push(`formatWindows: this tree ${say(here.format)}; ${TAG} ${say(tag.format)}`);
      return out;
    }
    const a = here.format.text;
    const b = tag.format.text;
    if (a !== b) {
      const linesA = a.split("\n");
      const linesB = b.split("\n");
      let line = 0;
      while (line < Math.max(linesA.length, linesB.length) && linesA[line] === linesB[line]) line += 1;
      out.push(
        `formatWindows line ${line + 1}: this tree ${JSON.stringify(linesA[line] ?? "(none)")}; ${TAG} ${JSON.stringify(linesB[line] ?? "(none)")}`,
      );
    }
  }
  return out;
}

async function exportNames(url: string): Promise<string[]> {
  return Object.keys((await import(url)) as object);
}

export type FileResult = {
  file: string;
  sites: number;
  reached: number;
  casesHere: number;
  casesTag: number;
  /** The cases the inventory expects on this runtime, at this file's sites. */
  expected: number;
  compared: number;
  returned: number;
  thrown: number;
  differing: number;
  /** Cases the inventory marks as needing ML-DSA-87, not expected on a runtime without it. */
  skippedCases: number;
  thrownCases: string[];
  testsFailedHere: string;
  testsFailedTag: string;
  /** Values the ML-DSA-87 sign probe made, in both runs; never replayed. */
  probeValues: number;
  /** Values made fresh on the tag or not recordable on either run; each is a difference. */
  unreplayed: number;
  seconds: number;
};

function failedTests(stdout: string): string {
  const match = /^(?:# |ℹ )fail (\d+)$/m.exec(stdout);
  return match === null ? "?" : match[1]!;
}

export type FileInput = {
  /** The test file's name under `tests/`. */
  file: string;
  sites: CallSite[];
  /** The inventory's entries for these sites; absent while the inventory is written. */
  expected: InventorySite[] | undefined;
  here: ChildRecord;
  tag: ChildRecord;
  runtime: Runtime;
  testsFailedHere?: string;
  testsFailedTag?: string;
};

/** The comparison of one test file's two runs, against each other and against the inventory, with a line for each difference. */
export function evaluateFile(input: FileInput): { result: FileResult; lines: string[] } {
  const { file, sites, expected, here, tag, runtime } = input;
  const lines: string[] = [];
  const known = new Set(sites.map(siteKey));
  const tagCases = new Map(tag.calls.map((call) => [caseKey(call), call]));
  const hereCases = new Map(here.calls.map((call) => [caseKey(call), call]));
  const result: FileResult = {
    file,
    sites: sites.length,
    reached: 0,
    casesHere: here.calls.length,
    casesTag: tag.calls.length,
    expected: 0,
    compared: 0,
    returned: 0,
    thrown: 0,
    differing: 0,
    skippedCases: 0,
    thrownCases: [],
    testsFailedHere: input.testsFailedHere ?? "0",
    testsFailedTag: input.testsFailedTag ?? "0",
    probeValues: here.replay.probe + tag.replay.probe,
    unreplayed: 0,
    seconds: 0,
  };
  for (const [key, call] of hereCases) {
    if (!known.has(call.site)) {
      lines.push(`  ${caseName(call)}: not a counted call site of ${file}`);
      result.differing += 1;
    }
    const other = tagCases.get(key);
    if (other === undefined) {
      lines.push(`  ${caseName(call)}: ran on this tree only`);
      result.differing += 1;
      continue;
    }
    result.compared += 1;
    if (call.outcome.kind === "returned") result.returned += 1;
    else result.thrown += 1;
    const found = compareOutcomes(call.outcome, other.outcome);
    if (found.length > 0) {
      result.differing += 1;
      for (const line of found) lines.push(`  ${caseName(call)}: ${line}`);
    } else if (call.outcome.kind === "thrown") {
      result.thrownCases.push(`${caseName(call)}: ${call.outcome.code} ${JSON.stringify(call.outcome.message)}`);
    }
  }
  for (const [key, call] of tagCases) {
    if (!hereCases.has(key)) {
      lines.push(`  ${caseName(call)}: ran on ${TAG} only`);
      result.differing += 1;
    }
  }
  const listed = new Map((expected ?? []).map((site) => [site.site, site]));
  for (const site of sites) {
    const key = siteKey(site);
    const reached = here.calls.some((call) => call.site === key) && tag.calls.some((call) => call.site === key);
    if (reached) result.reached += 1;
    if (expected === undefined) {
      if (!reached) {
        lines.push(`  ${key}: call site not reached (${site.text})`);
        result.differing += 1;
      }
      continue;
    }
    // The inventory decides which cases this run must reach; a case lost on both releases is a difference too.
    const entry = listed.get(key);
    const cases = new Map((entry?.cases ?? []).map((one) => [`${one.test}\u0000${one.ordinal}`, one]));
    const runs = new Set<string>();
    for (const call of here.calls) {
      if (call.site !== key) continue;
      const id = `${call.context}\u0000${call.ordinal}`;
      runs.add(id);
      const one = cases.get(id);
      if (one === undefined) {
        lines.push(`  ${caseName(call)}: reached on this tree, not in the inventory`);
        result.differing += 1;
      } else if (runtime === "no-pq" && one.needs === "pq") {
        lines.push(`  ${caseName(call)}: reached without ML-DSA-87, but the inventory marks it as needing ML-DSA-87`);
        result.differing += 1;
      } else if (runtime === "pq" && one.needs === "no-pq") {
        lines.push(`  ${caseName(call)}: reached with ML-DSA-87, but the inventory marks it as reached only without ML-DSA-87`);
        result.differing += 1;
      }
    }
    for (const one of cases.values()) {
      const wanted = one.needs === undefined || one.needs === runtime;
      if (wanted) result.expected += 1;
      if (runs.has(`${one.test}\u0000${one.ordinal}`)) continue;
      if (wanted) {
        lines.push(`  ${key} case "${one.test}" #${one.ordinal}: expected by the inventory, not reached on this tree`);
        result.differing += 1;
      } else if (one.needs === "pq") {
        result.skippedCases += 1;
      }
    }
  }
  // A value made fresh on the tag, or one that could not be recorded, may reach a compared input.
  for (const value of tag.replay.fresh) {
    lines.push(`  ${file}: ${value}: not replayed on ${tag.label}`);
    result.unreplayed += 1;
    result.differing += 1;
  }
  for (const record of [here, tag]) {
    for (const value of record.replay.unreplayable) {
      lines.push(`  ${file}: ${value}: not replayable on ${record.label}`);
      result.unreplayed += 1;
      result.differing += 1;
    }
  }
  // The child changes nothing a test of this tree sees.
  if (result.testsFailedHere !== "0") {
    lines.push(`  ${file}: ${result.testsFailedHere} failing tests in the run of this tree`);
    result.differing += 1;
  }
  return { result, lines };
}

const child = fileURLToPath(new URL("./audit-windows-v0230-child.ts", import.meta.url));

type ChildRun = { record: ChildRecord | undefined; stdout: string; stderr: string; status: number | null };

/** One run of a test file under the child; `record` is absent when the run wrote none or did not finish. */
function spawnChild(testFile: string, childConfig: ChildConfig, dir: string, name: string): ChildRun {
  const configPath = join(dir, `${name}.config.json`);
  writeFileSync(configPath, JSON.stringify(childConfig));
  const env: NodeJS.ProcessEnv = { ...process.env, CEDULON_COMPARE_CONFIG: configPath };
  // A child of `node --test` would otherwise report to that runner instead of running its tests.
  delete env.NODE_TEST_CONTEXT;
  // With the runtime probe forced off, a test that requires the PQ runtime would fail instead of skipping.
  if (childConfig.simulateNoPq === true) delete env.CEDULON_REQUIRE_PQ;
  const result = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "--no-warnings", "--import", pathToFileURL(child).href, join(root, "tests", testFile)],
    { cwd: root, env, maxBuffer: 1 << 30, encoding: "utf8" },
  );
  const record = existsSync(childConfig.out) ? (JSON.parse(readFileSync(childConfig.out, "utf8")) as ChildRecord) : undefined;
  return { record: record?.done === true ? record : undefined, stdout: result.stdout, stderr: result.stderr, status: result.status };
}

function runChild(testFile: string, childConfig: ChildConfig, dir: string, name: string): { record: ChildRecord; stdout: string } {
  const run = spawnChild(testFile, childConfig, dir, name);
  if (run.record === undefined) {
    throw new Error(`${childConfig.label} run of ${testFile} wrote no finished record (exit ${run.status}): ${run.stderr.slice(-2000)}`);
  }
  return { record: run.record, stdout: run.stdout };
}

/** The inventory of a full run: this tree's cases on the PQ runtime, each marked by the run with the runtime probe forced off. */
function inventoryOf(found: FoundSites, pqRuns: Map<string, ChildRecord>, noPqRuns: Map<string, ChildRecord>): Inventory {
  const ids = (record: ChildRecord | undefined, key: string): Map<string, InventoryCase> =>
    new Map(
      (record?.calls ?? [])
        .filter((call) => call.site === key)
        .map((call) => [`${call.context}\u0000${call.ordinal}`, { test: call.context, ordinal: call.ordinal }]),
    );
  const order = (a: InventoryCase, b: InventoryCase): number => (a.test < b.test ? -1 : a.test > b.test ? 1 : a.ordinal - b.ordinal);
  const sites: InventorySite[] = [];
  for (const [file, fileSites] of found.files) {
    for (const site of fileSites) {
      const key = siteKey(site);
      const withPq = ids(pqRuns.get(file), key);
      const withoutPq = ids(noPqRuns.get(file), key);
      const cases: InventoryCase[] = [];
      for (const [id, one] of withPq) cases.push(withoutPq.has(id) ? one : { ...one, needs: "pq" });
      for (const [id, one] of withoutPq) if (!withPq.has(id)) cases.push({ ...one, needs: "no-pq" });
      sites.push({ site: key, text: site.text, cases: cases.sort(order) });
    }
  }
  return { tag: TAG, node: process.versions.node, formatWindowsSites: found.formatSites.map(siteKey), sites };
}

/** The verdict of a run: no difference, at least one case compared, every access resolved, the inventory's sites as found. */
export function runPassed(results: FileResult[], found: FoundSites, siteMismatch: string[]): boolean {
  const differing = results.reduce((n, r) => n + r.differing, 0);
  const compared = results.reduce((n, r) => n + r.compared, 0);
  return differing === 0 && compared > 0 && found.unresolved.length === 0 && siteMismatch.length === 0;
}

/** The run of one test file on this tree with the runtime probe forced off, as `--write-inventory` makes it. */
export type NoPqRun = { record: ChildRecord | undefined; status: number | null; testsFailed: string };

export type RewriteInput = {
  /** The verdict of the full run (`runPassed`). */
  passed: boolean;
  found: FoundSites;
  pqRuns: Map<string, ChildRecord>;
  noPqRuns: Map<string, NoPqRun>;
  /** The inventory before the rewrite; absent when there is none yet. */
  old: Inventory | undefined;
  /** `--accept-removed`: write even when a case is removed or its ML-DSA-87 need changed. */
  acceptRemoved: boolean;
};

const needLabel = (needs: InventoryCase["needs"]): string =>
  needs === "pq" ? "needs ML-DSA-87" : needs === "no-pq" ? "reached only without ML-DSA-87" : "reached on both runtimes";

/**
 * The inventory a `--write-inventory` run writes, or none, with the lines it
 * prints. Each run without ML-DSA-87 must exit 0 with no failing test and a
 * finished record: a test that fails there would mark its classic cases as
 * needing ML-DSA-87. The new inventory's cases (call site, test, ordinal) are
 * compared with the old one's: removed cases, added cases and cases whose
 * ML-DSA-87 need changed are listed apart. A removed case or a changed need
 * is written only with `--accept-removed`.
 */
export function rewriteInventory(input: RewriteInput): { inventory: Inventory | undefined; lines: string[] } {
  const lines: string[] = [];
  for (const file of input.found.files.keys()) {
    const run = input.noPqRuns.get(file);
    if (run?.record === undefined) {
      lines.push(`  ${file}: no record of the run without ML-DSA-87`);
      continue;
    }
    if (run.status !== 0) lines.push(`  ${file}: ${run.status === null ? "ended by a signal" : `exit ${run.status}`} in the run without ML-DSA-87`);
    if (run.testsFailed !== "0") lines.push(`  ${file}: ${run.testsFailed} failing tests in the run without ML-DSA-87`);
  }
  const offPqFailed = lines.length > 0;
  const records = new Map([...input.noPqRuns].flatMap(([file, run]) => (run.record === undefined ? [] : [[file, run.record] as const])));
  const written = inventoryOf(input.found, input.pqRuns, records);

  const casesOf = (inventory: Inventory | undefined): Map<string, { site: string; one: InventoryCase }> =>
    new Map((inventory?.sites ?? []).flatMap((site) => site.cases.map((one) => [`${site.site}\u0000${one.test}\u0000${one.ordinal}`, { site: site.site, one }] as const)));
  const before = casesOf(input.old);
  const after = casesOf(written);
  const name = ({ site, one }: { site: string; one: InventoryCase }): string => `  ${site} case "${one.test}" #${one.ordinal}`;
  const removed = [...before].filter(([key]) => !after.has(key)).map(([, entry]) => `${name(entry)}: ${needLabel(entry.one.needs)}`);
  const added = [...after].filter(([key]) => !before.has(key)).map(([, entry]) => `${name(entry)}: ${needLabel(entry.one.needs)}`);
  const changed = [...after].flatMap(([key, entry]) => {
    const was = before.get(key);
    return was === undefined || was.one.needs === entry.one.needs ? [] : [`${name(entry)}: ${needLabel(was.one.needs)} before, now ${needLabel(entry.one.needs)}`];
  });
  lines.push(`cases removed: ${removed.length}`, ...removed, `cases added: ${added.length}`, ...added);
  lines.push(`cases whose ML-DSA-87 need changed: ${changed.length}`, ...changed);

  const counts = `${removed.length} cases removed, ${changed.length} cases with a changed ML-DSA-87 need`;
  if (!input.passed) lines.push("inventory not written: the run did not pass");
  else if (offPqFailed) lines.push("inventory not written: the run without ML-DSA-87 did not pass");
  else if (removed.length + changed.length > 0 && !input.acceptRemoved) lines.push(`inventory not written: ${counts}; --accept-removed writes it`);
  else {
    if (removed.length + changed.length > 0) lines.push(`written with --accept-removed: ${counts}, as listed above`);
    return { inventory: written, lines };
  }
  return { inventory: undefined, lines };
}

async function main(): Promise<number> {
  const started = Date.now();
  const args = process.argv.slice(2);
  const option = (name: string): string | undefined => {
    const at = args.indexOf(name);
    return at < 0 ? undefined : args[at + 1];
  };
  const treeArg = option("--tree");
  const keep = args.includes("--keep");
  const only = args.flatMap((arg, i) => (args[i - 1] === "--file" ? [arg.replace(/^tests[\\/]/, "")] : []));
  const simulateNoPq = args.includes("--simulate-no-pq");
  const writeInventory = args.includes("--write-inventory");
  const acceptRemoved = args.includes("--accept-removed");
  const inventoryPath = option("--inventory") ?? INVENTORY;
  const requirePq = process.env.CEDULON_REQUIRE_PQ === "1";
  // Without ML-DSA-87, CEDULON_REQUIRE_PQ=1 keeps every case expected, so the run fails instead of skipping.
  const runtime: Runtime = simulateNoPq ? "no-pq" : PQ_RUNTIME || requirePq ? "pq" : "no-pq";
  if (writeInventory && (only.length > 0 || simulateNoPq || !PQ_RUNTIME)) {
    throw new Error("--write-inventory needs a full run on a runtime with ML-DSA-87, without --file and --simulate-no-pq");
  }
  if (acceptRemoved && !writeInventory) throw new Error("--accept-removed applies to --write-inventory only");

  const found = callSites();
  const all = found.files;
  const files = [...all.keys()].filter((file) => only.length === 0 || only.includes(file));
  for (const file of only) if (!all.has(file)) throw new Error(`--file ${file}: no auditWindows call site there`);
  const totalSites = [...all.values()].reduce((n, sites) => n + sites.length, 0);
  console.log(`node ${process.versions.node}; call sites: ${totalSites} in ${all.size} test files`);
  for (const [file, sites] of all) console.log(`  ${file}: ${sites.length}`);
  console.log(`formatWindows call sites: ${found.formatSites.length} (located and listed in the inventory)`);
  const say = (access: UnresolvedAccess): string => `  ${access.file}:${access.line}:${access.column}: ${access.callee}: ${access.reason} (${access.text})`;
  for (const access of found.inspections) console.log(say(access));
  console.log(`inspections that cannot call a function: ${found.inspections.length}`);
  for (const access of found.unresolved) console.log(say(access));
  console.log(`unresolved accesses: ${found.unresolved.length}`);

  let inventory: Inventory | undefined;
  let siteMismatch: string[] = [];
  if (!writeInventory) {
    inventory = readInventory(inventoryPath);
    siteMismatch = inventorySiteMismatch(inventory, found);
    for (const line of siteMismatch) console.log(line);
    const cases = inventory.sites.reduce((n, site) => n + site.cases.length, 0);
    const pq = inventory.sites.reduce((n, site) => n + site.cases.filter((one) => one.needs === "pq").length, 0);
    console.log(`inventory: ${inventory.sites.length} call sites, ${cases} cases, ${pq} of them need ML-DSA-87`);
    console.log(siteMismatch.length === 0 ? "inventory call sites: as found" : `inventory call sites: ${siteMismatch.length} differences`);
  }

  const made = treeArg === undefined ? mkdtempSync(join(tmpdir(), "cedulon-v0230-")) : undefined;
  // Module URLs name real paths; a temporary directory can sit behind a link.
  const tree = realpathSync(treeArg ?? made!);
  const links: string[] = [];
  const work = mkdtempSync(join(tmpdir(), "cedulon-windows-compare-"));
  try {
    if (made !== undefined) extractTag(made, links);
    console.log(`${TAG} tree ${tree}`);
    const entry = (base: string, pkg: string): string => pathToFileURL(join(base, "packages", pkg, "dist", "index.js")).href;
    const redirect = async (pkg: string, withFallback: boolean): Promise<Redirect> => {
      const url = entry(withFallback ? tree : root, pkg);
      const names = await exportNames(url);
      if (!withFallback) return { url, names };
      const fallbackUrl = entry(root, pkg);
      const fallbackNames = (await exportNames(fallbackUrl)).filter((name) => !names.includes(name));
      return { url, names, fallbackUrl, fallbackNames };
    };
    const hereRedirects = { "@cedulon/audit": await redirect("audit", false) };
    const tagRedirects = { "@cedulon/audit": await redirect("audit", true), "@cedulon/cose": await redirect("cose", true) };
    for (const [specifier, r] of Object.entries(tagRedirects)) {
      console.log(`  ${specifier} on ${TAG}: ${r.names.length} names; from this tree, not in ${TAG}: ${r.fallbackNames!.join(", ") || "none"}`);
    }

    const results: FileResult[] = [];
    const lines: string[] = [];
    const pqRuns = new Map<string, ChildRecord>();
    const noPqRuns = new Map<string, NoPqRun>();
    let peakKiB = 0;
    for (const file of files) {
      const fileStarted = Date.now();
      const stem = file.replace(/\.test\.ts$/, "");
      const base = { root, simulateNoPq };
      const here = runChild(file, { ...base, label: "this tree", redirects: hereRedirects, out: join(work, `${stem}.here.json`) }, work, `${stem}.here`);
      const tag = runChild(
        file,
        { ...base, label: TAG, tree, redirects: tagRedirects, out: join(work, `${stem}.tag.json`), replay: join(work, `${stem}.here.json`) },
        work,
        `${stem}.tag`,
      );
      peakKiB = Math.max(peakKiB, here.record.maxRssKiB, tag.record.maxRssKiB);
      if (writeInventory) {
        pqRuns.set(file, here.record);
        const noPq = { root, simulateNoPq: true, label: "this tree", redirects: hereRedirects, out: join(work, `${stem}.no-pq.json`) };
        const run = spawnChild(file, noPq, work, `${stem}.no-pq`);
        noPqRuns.set(file, { record: run.record, status: run.status, testsFailed: failedTests(run.stdout) });
      }
      const sites = all.get(file)!;
      const expected = inventory?.sites.filter((site) => sites.some((one) => siteKey(one) === site.site));
      const { result, lines: found } = evaluateFile({
        file,
        sites,
        expected,
        here: here.record,
        tag: tag.record,
        runtime,
        testsFailedHere: failedTests(here.stdout),
        testsFailedTag: failedTests(tag.stdout),
      });
      lines.push(...found);
      result.seconds = (Date.now() - fileStarted) / 1000;
      results.push(result);
    }

    const sum = (pick: (r: FileResult) => number): number => results.reduce((n, r) => n + pick(r), 0);
    console.log(
      "file | sites | reached | cases this tree | cases tag | compared | returned | thrown | differing | failed tests this/tag | skipped cases | sign probe values | seconds",
    );
    for (const r of results) {
      console.log(
        `${r.file} | ${r.sites} | ${r.reached} | ${r.casesHere} | ${r.casesTag} | ${r.compared} | ${r.returned} | ${r.thrown} | ${r.differing} | ${r.testsFailedHere}/${r.testsFailedTag} | ${r.skippedCases} | ${r.probeValues} | ${r.seconds.toFixed(1)}`,
      );
    }
    for (const line of lines) console.log(line);
    for (const r of results) {
      for (const call of r.thrownCases) console.log(`  thrown on both: ${call}`);
    }
    const compared = sum((r) => r.compared);
    const differing = sum((r) => r.differing);
    console.log(
      `files: ${results.length} of ${all.size}; call sites: ${sum((r) => r.sites)}; reached: ${sum((r) => r.reached)}; calls compared: ${compared} (returned ${sum((r) => r.returned)}, thrown ${sum((r) => r.thrown)}); differences: ${differing}`,
    );
    if (inventory !== undefined) console.log(`cases expected by the inventory on this runtime: ${sum((r) => r.expected)}`);
    console.log(`values not replayed: ${sum((r) => r.unreplayed)}; ML-DSA-87 sign probe values: ${sum((r) => r.probeValues)}`);
    const skipped = sum((r) => r.skippedCases);
    const where = simulateNoPq ? "simulated" : `node ${process.versions.node}`;
    console.log(runtime === "pq" ? "skipped: 0 cases" : `skipped: ${skipped} cases that the inventory marks as needing ML-DSA-87 (runtime without ML-DSA-87, ${where})`);
    console.log(`time: ${((Date.now() - started) / 1000).toFixed(1)} s; peak RSS of one test file run: ${(peakKiB / 1024).toFixed(0)} MiB`);
    let pass = runPassed(results, found, siteMismatch);
    if (writeInventory) {
      const old = existsSync(inventoryPath) ? readInventory(inventoryPath) : undefined;
      const { inventory: written, lines: rewrite } = rewriteInventory({ passed: pass, found, pqRuns, noPqRuns, old, acceptRemoved });
      for (const line of rewrite) console.log(line);
      if (written === undefined) {
        pass = false;
      } else {
        writeFileSync(inventoryPath, inventoryText(written));
        const cases = written.sites.reduce((n, site) => n + site.cases.length, 0);
        const pq = written.sites.reduce((n, site) => n + site.cases.filter((one) => one.needs === "pq").length, 0);
        const noPq = written.sites.reduce((n, site) => n + site.cases.filter((one) => one.needs === "no-pq").length, 0);
        console.log(`inventory written: ${relative(root, inventoryPath)}: ${written.sites.length} call sites, ${cases} cases, ${pq} need ML-DSA-87, ${noPq} reached only without it`);
      }
    }
    console.log(pass ? "result: pass" : "result: FAIL");
    return pass ? 0 : 1;
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (made !== undefined && !keep) removeTag(made, links);
  }
}

// Imported by the comparator's own test for its parts; run as a script, it compares.
if (process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url) process.exitCode = await main();
