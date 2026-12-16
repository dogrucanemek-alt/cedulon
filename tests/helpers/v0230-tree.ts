/**
 * The tag `v0.23.0` as a built tree, for the comparisons with that release.
 *
 * The tag is extracted with `git archive` into a directory, linked to this
 * tree's installed dependencies, and built with `npm run build:packages`. A
 * link is a directory junction on Windows, which needs no symlink privilege,
 * and a symlink elsewhere; npm runs as a Node script, with no shell. The links
 * are removed before the directory, so the removal never follows one into
 * this tree.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, unlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { npmCli } from "./npm-cli.ts";

export const TAG = "v0.23.0";
export const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

function run(command: string, args: string[], cwd: string, input?: Buffer): Buffer {
  const result = spawnSync(command, args, { cwd, input, maxBuffer: 1 << 30 });
  if (result.status !== 0) {
    // npm and tsc print their errors on stdout; keep the end of both streams.
    const tail = (bytes: Buffer | null): string => String(bytes ?? "").slice(-4000);
    throw new Error(`${command} ${args.join(" ")} exited ${result.status}: ${tail(result.stderr)}\n${tail(result.stdout)}`);
  }
  return result.stdout;
}

/**
 * A link to the directory `target` at `path`, recorded in `links`. The type
 * "junction" makes a directory junction on Windows, where a symlink needs a
 * privilege (EPERM without it), and is ignored elsewhere, where this is a
 * symlink. `target` is absolute, as a junction needs.
 */
function linkDirectory(target: string, path: string, links: string[]): void {
  symlinkSync(target, path, "junction");
  links.push(path);
}

/**
 * The tag's tree with its own `@cedulon/*` links and this tree's other
 * dependencies, built. Only directories are linked: the one file there, npm's
 * hidden lockfile `.package-lock.json`, describes this tree's install and the
 * build does not need it. `ref` names another commit to build the same way.
 */
export function extractTag(dir: string, links: string[], ref: string = TAG): void {
  const archive = run("git", ["archive", "--format=tar", ref], root);
  run("tar", ["-x", "-f", "-", "-C", dir], dir, archive);
  const modules = join(dir, "node_modules");
  mkdirSync(join(modules, "@cedulon"), { recursive: true });
  for (const entry of readdirSync(join(root, "node_modules"))) {
    if (entry === "@cedulon") continue;
    const target = join(root, "node_modules", entry);
    if (!statSync(target).isDirectory()) continue;
    linkDirectory(target, join(modules, entry), links);
  }
  for (const pkg of readdirSync(join(dir, "packages"))) {
    const manifest = join(dir, "packages", pkg, "package.json");
    if (!existsSync(manifest)) continue;
    const name = (JSON.parse(readFileSync(manifest, "utf8")) as { name: string }).name;
    if (!name.startsWith("@cedulon/")) continue;
    linkDirectory(join(dir, "packages", pkg), join(modules, name), links);
  }
  const npm = npmCli(`${ref} build:packages`, "npm", ["run", "build:packages"]);
  run(npm.command, npm.args, dir);
}

/** Removes a tree `extractTag` made: each link goes before the directory, so the recursive removal never reaches this tree's node_modules through one. */
export function removeTag(dir: string, links: string[]): void {
  for (const link of links) unlinkSync(link);
  rmSync(dir, { recursive: true, force: true });
}
