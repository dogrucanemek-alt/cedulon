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

  // @cedulon/audit imports anchoredExtractOctets and verifyExtractTimeAnchor.
  // Published @cedulon/checkpoint@0.21.0 does not export them. The caret
  // ^0.21.0 admits that release. The floor can move only when the workspace
  // version moves; this tree does not bump it.
  it("audit's checkpoint floor excludes 0.21.0 once the workspace moves past it", () => {
    assert.equal(checkpointFloorTooLow("0.22.0", "^0.21.0"), true);
    assert.equal(checkpointFloorTooLow("0.22.0", "^0.22.0"), false);
    assert.equal(checkpointFloorTooLow("0.21.0", "^0.21.0"), false);
    const auditPkg = read("../packages/audit/package.json") as {
      dependencies: Record<string, string>;
    };
    const checkpointVersion = (read("../packages/checkpoint/package.json") as { version: string }).version;
    const range = auditPkg.dependencies["@cedulon/checkpoint"];
    assert.equal(checkpointFloorTooLow(checkpointVersion, range), false);
    if (checkpointVersion === "0.21.0") assert.equal(range, "^0.21.0");
    const checklist = readFileSync(new URL("../.github/workflows/release.yml", import.meta.url), "utf8");
    assert.equal(checklist.includes("anchoredExtractOctets"), true);
    assert.equal(checklist.includes("verifyExtractTimeAnchor"), true);
  });
});

/** True when `range` would still install checkpoint 0.21.0 after the workspace leaves that version. */
function checkpointFloorTooLow(workspaceVersion: string, range: string): boolean {
  if (workspaceVersion === "0.21.0") return false;
  const caret = /^(\^)(\d+)\.(\d+)\.(\d+)$/.exec(range);
  if (!caret) return true;
  const major = Number(caret[2]);
  const minor = Number(caret[3]);
  const patch = Number(caret[4]);
  if (major !== 0 || minor !== 21) return false;
  return patch === 0;
}
