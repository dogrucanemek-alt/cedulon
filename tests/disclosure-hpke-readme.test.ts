/**
 * The three examples in packages/disclosure-hpke/README.md are one module.
 * Their ```ts blocks, in order, are tests/fixtures/disclosure-hpke-readme.ts
 * byte for byte, so a README edit that drifts from the typechecked text fails.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Bodies of ```ts fences, in order, including the newline before each closer. */
export function readmeTsBlocks(markdown: string): string {
  const blocks: string[] = [];
  const re = /```ts\r?\n([\s\S]*?)```/g;
  for (const match of markdown.matchAll(re)) blocks.push(match[1] ?? "");
  return blocks.join("");
}

describe("disclosure-hpke README examples", () => {
  it("the README ts blocks are the typecheck fixture, byte for byte", () => {
    const readme = readFileSync(join(root, "packages", "disclosure-hpke", "README.md"), "utf8");
    const fixture = readFileSync(join(root, "tests", "fixtures", "disclosure-hpke-readme.ts"), "utf8");
    assert.equal(readmeTsBlocks(readme), fixture);
  });
});
