import { registerHooks } from "node:module";

/**
 * Simulates a SHA-256 collision between two different octet strings in the
 * workspace packages. Load this module with `node --import` before the entry
 * point, so the hook is in place before any package is fetched. Every package
 * `sha256Hex` is wrapped: while `__cedulonSha256Collision` holds
 * `{ presented, verified }`, a call over octets equal to `presented` hashes
 * `verified` instead, so both strings get one digest. Each such answer adds one
 * to `__cedulonSha256Collisions`. `__cedulonSha256Patched` lists the modules
 * wrapped.
 */
const needle = "export function sha256Hex(data) {";
const collide = [
  "    const collision = globalThis.__cedulonSha256Collision;",
  "    if (collision !== undefined && data instanceof Uint8Array && Buffer.compare(data, collision.presented) === 0) {",
  "        globalThis.__cedulonSha256Collisions = (globalThis.__cedulonSha256Collisions ?? 0) + 1;",
  "        data = collision.verified;",
  "    }",
].join("\n");

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    const module = /\/(packages\/[^/]+\/dist\/[^/]+\.js)$/.exec(path)?.[1];
    if (module === undefined) return loaded;
    const raw = loaded.source;
    const source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    if (source.includes("__cedulonSha256Patched") || !source.includes(needle)) return loaded;
    const injected = source.replace(
      needle,
      `globalThis.__cedulonSha256Patched = [...(globalThis.__cedulonSha256Patched ?? []), ${JSON.stringify(module)}];\n${needle}\n${collide}`,
    );
    return { ...loaded, source: injected };
  },
});
