import { strict as assert } from "node:assert";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";

import { mcpbManifest } from "../scripts/mcpb-manifest.ts";

// A release states the same name and the same version in more than one file,
// and each file is self-consistent, so nothing fails when one of them is left
// behind. These compare the declarations against each other.
//
// The first of these has already happened: the MCP Registry rejects an entry
// whose npm package does not carry a matching `mcpName`, and the 0.2.0 tarball
// carried none.

const read = (p: string) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));

describe("release manifest", () => {
  const pkg = read("../packages/mcp-server/package.json");
  const server = read("../server.json");

  it("the package claims the registry name that claims it", () => {
    assert.equal(
      pkg.mcpName,
      server.name,
      "mcpName in package.json must equal name in server.json, or the registry refuses the entry",
    );
  });

  // Every @cedulon dependency asked for ^0.3.0 while the packages moved to
  // 0.4.0. A caret range does not cross a minor, so a clean clone resolved the
  // workspace packages from the registry instead and built against a published
  // signature that had since changed. tsc --noEmit did not see it, because the
  // tsconfig paths resolve types from source while the build resolves from
  // dist, and nothing but a from-nothing build runs that path.
  it("internal dependency ranges admit the version the workspace builds", () => {
    const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "packages");
    let checked = 0;
    for (const name of readdirSync(dir)) {
      const manifestPath = join(dir, name, "package.json");
      if (!existsSync(manifestPath)) continue;
      const pkg = JSON.parse(readFileSync(manifestPath, "utf8")) as {
        name: string;
        dependencies?: Record<string, string>;
      };
      for (const [dep, range] of Object.entries(pkg.dependencies ?? {})) {
        if (!dep.startsWith("@cedulon/")) continue;
        const depPath = join(dir, dep.slice("@cedulon/".length), "package.json");
        if (!existsSync(depPath)) continue;
        const depVersion = (JSON.parse(readFileSync(depPath, "utf8")) as { version: string })
          .version;
        assert.equal(
          range,
          `^${depVersion}`,
          `${pkg.name} asks for ${dep}@${range}, but the workspace builds ${depVersion}; ` +
            "a clean clone would resolve that dependency from the registry instead",
        );
        checked += 1;
      }
    }
    assert.ok(checked > 0, "no internal dependencies were checked");
  });

  it("the registry entry points at the version that exists", () => {
    const npmPackage = server.packages.find(
      (p: { registryType: string; identifier: string }) =>
        p.registryType === "npm" && p.identifier === pkg.name,
    );
    assert.ok(npmPackage, `server.json lists no npm package for ${pkg.name}`);
    assert.equal(npmPackage.version, pkg.version);
    assert.equal(server.version, pkg.version);
  });

  // The site once carried "Open source (MIT)" in its og:description while the
  // LICENSE file, all eleven package manifests, and the page's own footer said
  // Apache-2.0. It was a marketing sentence written apart from the file it
  // describes, and nothing compared the two. This does.
  it("no published surface names a licence the project does not use", () => {
    const declared = read("../package.json").license as string;
    const surfaces = [
      "../README.md",
      "../site/index.html",
      "../site/tr/index.html",
      "../site/payments.html",
      "../site/verify.html",
      "../site/spec.html",
      "../site/privacy.html",
      "../packages/mcp-server/README.md",
    ];
    const others = ["MIT", "GPL", "AGPL", "LGPL", "BSD", "MPL", "Unlicense", "ISC"];
    for (const surface of surfaces) {
      const text = readFileSync(new URL(surface, import.meta.url), "utf8");
      for (const name of others) {
        assert.doesNotMatch(
          text,
          new RegExp(`\\b${name}\\b`),
          `${surface} names ${name}, but this project is ${declared}`,
        );
      }
    }
  });

  // The connector directory rejects a local connector outright when the
  // privacy policy is missing or incomplete, and the policy has to be
  // reachable from three places at once: the manifest, the README that ships
  // inside the bundle, and an HTTPS page. Any one of them going missing is the
  // whole submission.
  it("declares a privacy policy the directory will accept", () => {
    const manifest = mcpbManifest() as { manifest_version: string; privacy_policies?: string[] };
    assert.ok(
      Number.parseFloat(manifest.manifest_version) >= 0.2,
      "privacy_policies needs manifest_version 0.2 or later",
    );
    const urls = manifest.privacy_policies;
    assert.ok(Array.isArray(urls) && urls.length > 0, "manifest declares no privacy_policies");
    for (const url of urls) {
      assert.ok(url.startsWith("https://"), `privacy policy URL is not HTTPS: ${url}`);
    }

    const shipped = readFileSync(new URL("../packages/mcp-server/README.md", import.meta.url), "utf8");
    assert.match(shipped, /^##\s+Privacy Policy$/m, "the shipped README has no Privacy Policy section");
    for (const url of urls) {
      assert.ok(shipped.includes(url), `the shipped README does not link ${url}`);
    }
  });

  // The packages move in lockstep, and phase B code in @cedulon/audit, receipts and
  // checkpoint uses names that 0.21.0 of cose, receipts and checkpoint do not export.
  // So every @cedulon/* range is the caret of that package's current version: a
  // release that bumps the workspace must raise every internal floor with it.
  it("every internal @cedulon/* dependency floor is the dependency's current version", () => {
    assert.deepEqual(internalFloorsBehind(workspacePackages()), []);

    // A release prepared the right way (every version and every internal range
    // moved together) passes, whatever version the tree is at today.
    const released = workspacePackages().map((pkg) => ({
      ...pkg,
      version: "9.1.0",
      dependencies: Object.fromEntries(
        Object.entries(pkg.dependencies).map(([dep, range]) => [dep, dep.startsWith("@cedulon/") ? "^9.1.0" : range]),
      ),
    }));
    assert.deepEqual(internalFloorsBehind(released), []);

    // Fixed packages, independent of the tree: each edge left behind is named.
    const fixed: WorkspacePackage[] = [
      { name: "@cedulon/cose", version: "9.1.0", dependencies: {} },
      { name: "@cedulon/receipts", version: "9.1.0", dependencies: { "@cedulon/cose": "^9.0.0" } },
      { name: "@cedulon/audit", version: "9.1.0", dependencies: { "@cedulon/cose": "^9.1.0", "@cedulon/receipts": "^9.0.0", left: "^1.0.0" } },
    ];
    assert.deepEqual(internalFloorsBehind(fixed), [
      "@cedulon/receipts -> @cedulon/cose: ^9.0.0, workspace has 9.1.0",
      "@cedulon/audit -> @cedulon/receipts: ^9.0.0, workspace has 9.1.0",
    ]);
  });
});

type WorkspacePackage = { name: string; version: string; dependencies: Record<string, string> };

function workspacePackages(): WorkspacePackage[] {
  const dir = new URL("../packages/", import.meta.url);
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && existsSync(new URL(`${entry.name}/package.json`, dir)))
    .map((entry) => JSON.parse(readFileSync(new URL(`${entry.name}/package.json`, dir), "utf8")) as WorkspacePackage)
    .map((pkg) => ({ name: pkg.name, version: pkg.version, dependencies: pkg.dependencies ?? {} }));
}

/** Every internal dependency whose range is not `^<that package's version>`. */
function internalFloorsBehind(packages: WorkspacePackage[]): string[] {
  const versions = new Map(packages.map((pkg) => [pkg.name, pkg.version]));
  const out: string[] = [];
  for (const pkg of packages) {
    for (const [dep, range] of Object.entries(pkg.dependencies)) {
      const version = versions.get(dep);
      if (version === undefined) continue;
      if (range !== `^${version}`) out.push(`${pkg.name} -> ${dep}: ${range}, workspace has ${version}`);
    }
  }
  return out;
}
