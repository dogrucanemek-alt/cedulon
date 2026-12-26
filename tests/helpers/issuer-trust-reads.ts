/**
 * `audit` reads `issuerTrust` and its `publicKeyPem` at several places. An
 * input whose getter answers differently from one read to the next shows how
 * often, and where, each is read. `issuerTrustReads` runs one stored H5a input
 * with every such change and returns the order of the reads and one digest of
 * all the answers, to compare with those of the release before.
 */
import { createHash } from "node:crypto";
import { reviveH5aEqualityInput } from "./h5a-run-audit-equality.ts";

type Rec = Record<string, unknown>;

/** `value(kind, n)` gives the answer to the nth read (from 0) of that kind. */
function withReads(input: Rec, value: (kind: "trust" | "pem", n: number) => unknown): { input: Rec; order: () => string } {
  let order = "";
  let trustReads = 0;
  let pemReads = 0;
  const trust = {};
  Object.defineProperty(trust, "publicKeyPem", {
    enumerable: true,
    configurable: true,
    get() {
      order += "p";
      return value("pem", pemReads++);
    },
  });
  const changed = { ...input };
  Object.defineProperty(changed, "issuerTrust", {
    enumerable: true,
    configurable: true,
    get() {
      order += "t";
      const given = value("trust", trustReads++);
      return given === true ? trust : given;
    },
  });
  return { input: changed, order: () => order };
}

function answer(audit: (input: never) => unknown, input: Rec): string {
  try {
    return JSON.stringify(audit(input as never));
  } catch (error) {
    return `threw ${(error as Error).message}`;
  }
}

export function issuerTrustReads(audit: (input: never) => unknown, stored: unknown): { order: string; answers: string } {
  const fresh = () => reviveH5aEqualityInput(structuredClone(stored)) as Rec;
  const pem = (fresh().issuerTrust as { publicKeyPem: unknown }).publicKeyPem;
  const steady = withReads(fresh(), (kind) => (kind === "pem" ? pem : true));
  const all = [answer(audit, steady.input)];
  const order = steady.order();
  for (const [kind, letter, good, bad] of [
    ["pem", "p", pem, "not a key"],
    ["trust", "t", true, undefined],
    ["trust", "t", true, null],
  ] as const) {
    const reads = order.split(letter).length - 1;
    for (let cut = 0; cut <= reads; cut += 1) {
      for (const [before, after] of [[good, bad], [bad, good]] as const) {
        const run = withReads(fresh(), (asked, n) => (asked !== kind ? (asked === "pem" ? pem : true) : n < cut ? before : after));
        all.push(answer(audit, run.input), run.order());
      }
    }
  }
  return { order, answers: createHash("sha256").update(all.join("\n")).digest("hex") };
}
