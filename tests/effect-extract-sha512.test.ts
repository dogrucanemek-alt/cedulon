/**
 * SHA-512 Ed25519 effect extract: the four names load from the temporary
 * conditional entry, 128-hex rows sign and verify, and 64-hex rows are
 * refused by the SHA-512 shape. The body of a 128-hex row is the size
 * fixture's one-row extract.
 */
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { canonical } from "@cedulon/core";
import { pemSigner } from "@cedulon/cose";
import {
  effectExtractShapeRefusal,
  generateEffectExtractKeys,
  signEffectExtract,
  verifyEffectExtract,
  type EffectExtractClaims,
  type SignedEffectExtract,
} from "@cedulon/effect-extract";
import { oneRowExtractBody, sha512Hex, type EffectBodySha512 } from "./fixtures/sha512-sizes.ts";

const H64 = createHash("sha256").update("cedulon/effect-extract-sha512").digest("hex");
const H512 = sha512Hex("t-effect");
const NOW = 1_700_000_000_000;
const END = NOW + 3_600_000;

type Sha512Api = {
  effectExtractShapeRefusalSha512: (body: unknown) => string | null;
  effectExtractEncodeRefusalSha512: (signed: SignedEffectExtract) => string | null;
  signEffectExtractSha512: (
    body: EffectExtractClaims,
    privateKeyPem: string,
    publicKeyPem: string,
  ) => SignedEffectExtract;
  verifyEffectExtractSha512: (signed: SignedEffectExtract, expectedSignerKeyPem?: string) => boolean;
};

async function effectSha512(): Promise<Sha512Api> {
  return (await import("@cedulon/effect-extract/effect-sha512")) as Sha512Api;
}

function body512(over: Partial<EffectBodySha512> = {}): EffectExtractClaims {
  return { ...oneRowExtractBody(), ...over } as EffectExtractClaims;
}

function row512(over: Record<string, unknown> = {}): EffectExtractClaims["effects"][number] {
  return { ...oneRowExtractBody().effects[0]!, ...over } as EffectExtractClaims["effects"][number];
}

function classicBody(): EffectExtractClaims {
  return {
    deciderId: "decider-1",
    channelId: "ig-dm",
    windowStartMs: NOW,
    windowEndMs: END,
    effects: [
      {
        ref: "ref-1",
        effectHash: H64,
        effectClass: "ig-dm-reply",
        timestampMs: NOW + 1_000,
      },
    ],
  };
}

describe("SHA-512 effect extract: names and a 128-hex row", () => {
  it("the four names load from the conditional entry", async () => {
    const api = await effectSha512();
    assert.equal(typeof api.effectExtractShapeRefusalSha512, "function");
    assert.equal(typeof api.effectExtractEncodeRefusalSha512, "function");
    assert.equal(typeof api.signEffectExtractSha512, "function");
    assert.equal(typeof api.verifyEffectExtractSha512, "function");
  });

  it("a 128-hex row: the SHA-512 shape is null", async () => {
    const api = await effectSha512();
    assert.equal(api.effectExtractShapeRefusalSha512(body512()), null);
  });

  it("a 128-hex row: signing works", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(signed.body.effects[0]?.effectHash, H512);
    assert.equal(typeof signed.signature, "string");
    assert.equal(signed.publicKeyPem, keys.publicKeyPem);
  });

  it("a 128-hex row: verification is true", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(api.verifyEffectExtractSha512(signed), true);
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), true);
  });
});

describe("SHA-512 effect extract: a 64-hex row is refused", () => {
  it("a 64-hex row: the SHA-512 shape is malformed-effect-hash", async () => {
    const api = await effectSha512();
    assert.equal(
      api.effectExtractShapeRefusalSha512(body512({ effects: [row512({ effectHash: H64 })] })),
      "malformed-effect-hash",
    );
  });

  it("a 64-hex row: the SHA-512 encode refusal is malformed-effect-hash", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = signEffectExtract(classicBody(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(api.effectExtractEncodeRefusalSha512(signed), "malformed-effect-hash");
  });

  it("a 64-hex row: the SHA-512 signer throws malformed-effect-hash", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    assert.throws(
      () =>
        api.signEffectExtractSha512(
          body512({ effects: [row512({ effectHash: H64 })] }),
          keys.privateKeyPem,
          keys.publicKeyPem,
        ),
      /malformed-effect-hash/,
    );
  });

  it("a 64-hex row signed by the classic signer: the SHA-512 verifier is false", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = signEffectExtract(classicBody(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyEffectExtract(signed, keys.publicKeyPem), true);
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), false);
  });
});

describe("SHA-512 effect extract: hash grammar refusals", () => {
  it("a null effectHash is malformed-effect-hash", async () => {
    const api = await effectSha512();
    assert.equal(
      api.effectExtractShapeRefusalSha512(body512({ effects: [row512({ effectHash: null })] })),
      "malformed-effect-hash",
    );
  });

  it("an upper-case 128-hex effectHash is malformed-effect-hash", async () => {
    const api = await effectSha512();
    assert.equal(
      api.effectExtractShapeRefusalSha512(body512({ effects: [row512({ effectHash: H512.toUpperCase() })] })),
      "malformed-effect-hash",
    );
  });

  it("a 127-character effectHash is malformed-effect-hash", async () => {
    const api = await effectSha512();
    assert.equal(
      api.effectExtractShapeRefusalSha512(body512({ effects: [row512({ effectHash: H512.slice(0, 127) })] })),
      "malformed-effect-hash",
    );
  });

  it("a 129-character effectHash is malformed-effect-hash", async () => {
    const api = await effectSha512();
    assert.equal(
      api.effectExtractShapeRefusalSha512(body512({ effects: [row512({ effectHash: `${H512}a` })] })),
      "malformed-effect-hash",
    );
  });

  it("mixed 128-hex and 64-hex rows are malformed-effect-hash", async () => {
    const api = await effectSha512();
    assert.equal(
      api.effectExtractShapeRefusalSha512(
        body512({
          effects: [row512(), row512({ ref: "t-ref-2", effectHash: H64 })],
        }),
      ),
      "malformed-effect-hash",
    );
  });
});

describe("SHA-512 effect extract: key, signature, order and encode", () => {
  it("a wrong key is false", async () => {
    const api = await effectSha512();
    const a = generateEffectExtractKeys();
    const b = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), a.privateKeyPem, a.publicKeyPem);
    assert.equal(api.verifyEffectExtractSha512(signed, b.publicKeyPem), false);
  });

  it("a changed signature is false", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    const flipped = Buffer.from(signed.signature, "base64");
    flipped[0] = flipped[0]! ^ 0xff;
    assert.equal(
      api.verifyEffectExtractSha512({ ...signed, signature: flipped.toString("base64") }, keys.publicKeyPem),
      false,
    );
  });

  it("several shape faults: the SHA-512 shape names the same first fault as the classic function", async () => {
    const api = await effectSha512();
    const faulted = { ...classicBody(), extra: true, effects: [{ ...classicBody().effects[0]!, effectHash: "zz" }] };
    const classic = effectExtractShapeRefusal(faulted);
    assert.equal(classic, "unknown-effect-field-extra");
    assert.equal(api.effectExtractShapeRefusalSha512(faulted), classic);
  });

  it("a valid SHA-512 shape with a lone surrogate: encode is lone-surrogate", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const body = body512({ effects: [row512({ actor: "\uD800" })] });
    assert.equal(api.effectExtractShapeRefusalSha512(body), null);
    const signed = {
      body,
      signature: "AA==",
      publicKeyPem: keys.publicKeyPem,
    };
    assert.equal(api.effectExtractEncodeRefusalSha512(signed), "lone-surrogate");
  });

  it("effects: []: the same valid signature is accepted by both verifiers", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const empty = body512({ effects: [] });
    const signed = signEffectExtract(empty, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyEffectExtract(signed, keys.publicKeyPem), true);
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), true);
  });
});

type MemberFault = "accessor" | "symbol" | "non-enumerable";
type MemberLevel = "body" | "effects" | "row";

function thrownCode(fn: () => unknown): string | null {
  try {
    fn();
    return null;
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

function flipHashRow(calls: { n: number }): EffectExtractClaims["effects"][number] {
  const row = { ...oneRowExtractBody().effects[0]! };
  Object.defineProperty(row, "effectHash", {
    enumerable: true,
    configurable: true,
    get() {
      calls.n += 1;
      return calls.n === 1 ? H512 : H64;
    },
  });
  return row as EffectExtractClaims["effects"][number];
}

function withMemberFault(
  level: MemberLevel,
  fault: MemberFault,
  calls: { n: number },
): EffectExtractClaims {
  const body = body512();
  const row = { ...body.effects[0]! };
  const effects = [row];
  body.effects = effects;
  const target: object = level === "body" ? body : level === "effects" ? effects : row;
  if (fault === "accessor") {
    const name = level === "row" ? "effectHash" : level === "effects" ? "0" : "deciderId";
    const first = level === "row" ? H512 : level === "effects" ? row : body.deciderId;
    Object.defineProperty(target, name, {
      enumerable: true,
      configurable: true,
      get() {
        calls.n += 1;
        return first;
      },
    });
  } else if (fault === "symbol") {
    Object.defineProperty(target, Symbol("extract-member"), {
      value: 1,
      enumerable: true,
      configurable: true,
    });
  } else {
    Object.defineProperty(target, "hiddenExtractMember", {
      value: 1,
      enumerable: false,
      configurable: true,
    });
  }
  return body;
}

function signedCanonical(
  body: EffectExtractClaims,
  keys: { privateKeyPem: string; publicKeyPem: string },
): SignedEffectExtract {
  const payload = Buffer.from(canonical(body), "utf8");
  const signature = Buffer.from(pemSigner(keys.privateKeyPem, keys.publicKeyPem).sign(payload)).toString(
    "base64",
  );
  return { body, signature, publicKeyPem: keys.publicKeyPem };
}

function revokedProxy(): object {
  const held = Proxy.revocable({}, {});
  held.revoke();
  return held.proxy;
}

function envelopeReads(signed: SignedEffectExtract): {
  wrapped: SignedEffectExtract;
  reads: { body: number; signature: number; publicKeyPem: number };
} {
  const reads = { body: 0, signature: 0, publicKeyPem: 0 };
  const names = new Set(["body", "signature", "publicKeyPem"]);
  const wrapped = new Proxy(signed, {
    get(target, prop, receiver) {
      if (typeof prop === "string" && names.has(prop)) {
        reads[prop as keyof typeof reads] += 1;
      }
      return Reflect.get(target, prop, receiver);
    },
    getOwnPropertyDescriptor(target, prop) {
      if (typeof prop === "string" && names.has(prop)) {
        reads[prop as keyof typeof reads] += 1;
      }
      return Reflect.getOwnPropertyDescriptor(target, prop);
    },
  });
  return { wrapped, reads };
}

describe("SHA-512 effect extract: one copy of the body", () => {
  it("an effectHash accessor that yields 128 hex then 64 hex is malformed-extract-members at signing", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const calls = { n: 0 };
    const body = body512({ effects: [flipHashRow(calls)] });
    let signed: SignedEffectExtract | undefined;
    const code = thrownCode(() => {
      signed = api.signEffectExtractSha512(body, keys.privateKeyPem, keys.publicKeyPem);
    });
    assert.equal(code, "malformed-extract-members");
    assert.equal(calls.n, 0);
    assert.equal(signed, undefined);
  });

  it("a valid 128-hex signed extract verifies under SHA-512 and not under the classic verifier", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    const wire = JSON.parse(JSON.stringify(signed)) as SignedEffectExtract;
    assert.equal(wire.body.effects.length >= 1, true);
    assert.equal(wire.body.effects[0]?.effectHash.length, 128);
    assert.equal(api.verifyEffectExtractSha512(wire, keys.publicKeyPem), true);
    assert.equal(verifyEffectExtract(wire, keys.publicKeyPem), false);
  });

  it("the returned body is not the caller's object", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const input = body512();
    const signed = api.signEffectExtractSha512(input, keys.privateKeyPem, keys.publicKeyPem);
    assert.notEqual(signed.body, input);
    assert.notEqual(signed.body.effects, input.effects);
    assert.notEqual(signed.body.effects[0], input.effects[0]);
  });

  it("changing the caller's object after signing does not change the returned body", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const input = body512();
    const signed = api.signEffectExtractSha512(input, keys.privateKeyPem, keys.publicKeyPem);
    input.deciderId = "changed";
    input.effects[0]!.effectHash = H64;
    input.effects.push(row512({ ref: "t-ref-2" }));
    assert.equal(signed.body.deciderId, "verax");
    assert.equal(signed.body.effects[0]?.effectHash, H512);
    assert.equal(signed.body.effects.length, 1);
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), true);
  });

  it("an effects array of zero rows with only the built-in length is accepted", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const empty = body512({ effects: [] });
    assert.deepEqual(Reflect.ownKeys(empty.effects), ["length"]);
    assert.equal(api.effectExtractShapeRefusalSha512(empty), null);
    const signed = api.signEffectExtractSha512(empty, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), true);
  });

  it("an effects array of one row with only the built-in length and its index is accepted", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const body = body512();
    assert.deepEqual(Reflect.ownKeys(body.effects), ["0", "length"]);
    assert.equal(api.effectExtractShapeRefusalSha512(body), null);
    const signed = api.signEffectExtractSha512(body, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), true);
  });
});

describe("SHA-512 effect extract: extra own members of the effects array", () => {
  it("an own enumerable map on effects is malformed-extract-members at signing", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const body = body512();
    Object.defineProperty(body.effects, "map", {
      value: function map() {
        return [];
      },
      enumerable: true,
      configurable: true,
      writable: true,
    });
    assert.equal(
      thrownCode(() => api.signEffectExtractSha512(body, keys.privateKeyPem, keys.publicKeyPem)),
      "malformed-extract-members",
    );
  });

  it("an own enumerable map on effects is malformed-extract-members at the shape check", async () => {
    const api = await effectSha512();
    const body = body512();
    Object.defineProperty(body.effects, "map", {
      value: function map() {
        return [];
      },
      enumerable: true,
      configurable: true,
      writable: true,
    });
    assert.equal(api.effectExtractShapeRefusalSha512(body), "malformed-extract-members");
  });

  it("an own enumerable map on effects is malformed-extract-members at the encode check", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const body = body512();
    Object.defineProperty(body.effects, "map", {
      value: function map() {
        return [];
      },
      enumerable: true,
      configurable: true,
      writable: true,
    });
    const signed = { body, signature: "AA==", publicKeyPem: keys.publicKeyPem };
    assert.equal(api.effectExtractEncodeRefusalSha512(signed), "malformed-extract-members");
  });

  it("an own enumerable map on effects is false at verification", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const body = body512();
    Object.defineProperty(body.effects, "map", {
      value: function map() {
        return [];
      },
      enumerable: true,
      configurable: true,
      writable: true,
    });
    const signed = signedCanonical(body, keys);
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), false);
  });

  it("an own enumerable extra key on effects is malformed-extract-members at signing", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const body = body512();
    Object.defineProperty(body.effects, "extra", {
      value: true,
      enumerable: true,
      configurable: true,
      writable: true,
    });
    assert.equal(
      thrownCode(() => api.signEffectExtractSha512(body, keys.privateKeyPem, keys.publicKeyPem)),
      "malformed-extract-members",
    );
  });

  it("an own enumerable extra key on effects is malformed-extract-members at the shape check", async () => {
    const api = await effectSha512();
    const body = body512();
    Object.defineProperty(body.effects, "extra", {
      value: true,
      enumerable: true,
      configurable: true,
      writable: true,
    });
    assert.equal(api.effectExtractShapeRefusalSha512(body), "malformed-extract-members");
  });

  it("an own enumerable extra key on effects is malformed-extract-members at the encode check", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const body = body512();
    Object.defineProperty(body.effects, "extra", {
      value: true,
      enumerable: true,
      configurable: true,
      writable: true,
    });
    const signed = { body, signature: "AA==", publicKeyPem: keys.publicKeyPem };
    assert.equal(api.effectExtractEncodeRefusalSha512(signed), "malformed-extract-members");
  });

  it("an own enumerable extra key on effects is false at verification", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    Object.defineProperty(signed.body.effects, "extra", {
      value: true,
      enumerable: true,
      configurable: true,
      writable: true,
    });
    assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), false);
  });
});

describe("SHA-512 effect extract: accessor, symbol and non-enumerable members", () => {
  const levels: MemberLevel[] = ["body", "effects", "row"];
  const faults: MemberFault[] = ["accessor", "symbol", "non-enumerable"];

  for (const level of levels) {
    for (const fault of faults) {
      it(`${fault === "accessor" ? "an" : "a"} ${fault} at the ${level} is malformed-extract-members at signing, getter calls 0, no signature`, async () => {
        const api = await effectSha512();
        const keys = generateEffectExtractKeys();
        const calls = { n: 0 };
        const body = withMemberFault(level, fault, calls);
        let signed: SignedEffectExtract | undefined;
        const code = thrownCode(() => {
          signed = api.signEffectExtractSha512(body, keys.privateKeyPem, keys.publicKeyPem);
        });
        assert.equal(code, "malformed-extract-members");
        assert.equal(calls.n, 0);
        assert.equal(signed, undefined);
      });

      it(`${fault === "accessor" ? "an" : "a"} ${fault} at the ${level} is malformed-extract-members at the shape check, getter calls 0`, async () => {
        const api = await effectSha512();
        const calls = { n: 0 };
        const body = withMemberFault(level, fault, calls);
        assert.equal(api.effectExtractShapeRefusalSha512(body), "malformed-extract-members");
        assert.equal(calls.n, 0);
      });

      it(`${fault === "accessor" ? "an" : "a"} ${fault} at the ${level} is malformed-extract-members at the encode check, getter calls 0`, async () => {
        const api = await effectSha512();
        const keys = generateEffectExtractKeys();
        const calls = { n: 0 };
        const body = withMemberFault(level, fault, calls);
        const signed = { body, signature: "AA==", publicKeyPem: keys.publicKeyPem };
        assert.equal(api.effectExtractEncodeRefusalSha512(signed), "malformed-extract-members");
        assert.equal(calls.n, 0);
      });

      it(`${fault === "accessor" ? "an" : "a"} ${fault} at the ${level} is false at verification, getter calls 0`, async () => {
        const api = await effectSha512();
        const keys = generateEffectExtractKeys();
        const calls = { n: 0 };
        const body = withMemberFault(level, fault, calls);
        const signed = signedCanonical(body, keys);
        calls.n = 0;
        assert.equal(api.verifyEffectExtractSha512(signed, keys.publicKeyPem), false);
        assert.equal(calls.n, 0);
      });
    }
  }
});

describe("SHA-512 effect extract: refusal order", () => {
  it("a copy failure together with a shape fault is malformed-extract-members", async () => {
    const api = await effectSha512();
    const calls = { n: 0 };
    const body = body512();
    delete (body as { deciderId?: string }).deciderId;
    Object.defineProperty(body, "channelId", {
      enumerable: true,
      configurable: true,
      get() {
        calls.n += 1;
        return "transition";
      },
    });
    assert.equal(api.effectExtractShapeRefusalSha512(body), "malformed-extract-members");
    assert.equal(calls.n, 0);
  });

  it("a non-object body is missing-extract-body", async () => {
    const api = await effectSha512();
    assert.equal(api.effectExtractShapeRefusalSha512(null), "missing-extract-body");
    assert.equal(api.effectExtractShapeRefusalSha512("extract"), "missing-extract-body");
    assert.equal(api.effectExtractShapeRefusalSha512([]), "missing-extract-body");
  });
});

describe("SHA-512 effect extract: the verifier reads each envelope member once", () => {
  it("the verifier reads body once, counting descriptor and get reads together", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    const { wrapped, reads } = envelopeReads(signed);
    assert.equal(api.verifyEffectExtractSha512(wrapped, keys.publicKeyPem), true);
    assert.equal(reads.body, 1);
  });

  it("the verifier reads signature once, counting descriptor and get reads together", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    const { wrapped, reads } = envelopeReads(signed);
    assert.equal(api.verifyEffectExtractSha512(wrapped, keys.publicKeyPem), true);
    assert.equal(reads.signature, 1);
  });

  it("the verifier reads publicKeyPem once, counting descriptor and get reads together", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    const { wrapped, reads } = envelopeReads(signed);
    assert.equal(api.verifyEffectExtractSha512(wrapped, keys.publicKeyPem), true);
    assert.equal(reads.publicKeyPem, 1);
  });
});

describe("SHA-512 effect extract: a revoked Proxy stays a named refusal or false", () => {
  it("a revoked Proxy envelope is false at verification", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    assert.equal(api.verifyEffectExtractSha512(revokedProxy() as SignedEffectExtract, keys.publicKeyPem), false);
  });

  it("a revoked Proxy body is false at verification", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(
      api.verifyEffectExtractSha512(
        { body: revokedProxy() as EffectExtractClaims, signature: signed.signature, publicKeyPem: keys.publicKeyPem },
        keys.publicKeyPem,
      ),
      false,
    );
  });

  it("a revoked Proxy effects array is false at verification", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    const body = { ...body512(), effects: revokedProxy() as EffectExtractClaims["effects"] };
    assert.equal(
      api.verifyEffectExtractSha512(
        { body, signature: signed.signature, publicKeyPem: keys.publicKeyPem },
        keys.publicKeyPem,
      ),
      false,
    );
  });

  it("a revoked Proxy body is malformed-extract-members at the shape check", async () => {
    const api = await effectSha512();
    assert.equal(api.effectExtractShapeRefusalSha512(revokedProxy()), "malformed-extract-members");
  });

  it("a revoked Proxy effects array is malformed-extract-members at the shape check", async () => {
    const api = await effectSha512();
    const body = { ...body512(), effects: revokedProxy() as EffectExtractClaims["effects"] };
    assert.equal(api.effectExtractShapeRefusalSha512(body), "malformed-extract-members");
  });

  it("a revoked Proxy envelope is missing-extract-body at the encode check", async () => {
    const api = await effectSha512();
    assert.equal(api.effectExtractEncodeRefusalSha512(revokedProxy() as SignedEffectExtract), "missing-extract-body");
  });

  it("a revoked Proxy body is malformed-extract-members at the encode check", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(
      api.effectExtractEncodeRefusalSha512({
        body: revokedProxy() as EffectExtractClaims,
        signature: signed.signature,
        publicKeyPem: keys.publicKeyPem,
      }),
      "malformed-extract-members",
    );
  });

  it("a revoked Proxy effects array is malformed-extract-members at the encode check", async () => {
    const api = await effectSha512();
    const keys = generateEffectExtractKeys();
    const signed = api.signEffectExtractSha512(body512(), keys.privateKeyPem, keys.publicKeyPem);
    const body = { ...body512(), effects: revokedProxy() as EffectExtractClaims["effects"] };
    assert.equal(
      api.effectExtractEncodeRefusalSha512({
        body,
        signature: signed.signature,
        publicKeyPem: keys.publicKeyPem,
      }),
      "malformed-extract-members",
    );
  });
});

describe("SHA-512 effect extract: the effects length descriptor is read once", () => {
  it("the shape check reads the effects length descriptor once", async () => {
    const api = await effectSha512();
    let lengthReads = 0;
    const effects = new Proxy(body512().effects, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "length") lengthReads += 1;
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const body = { ...body512(), effects };
    assert.equal(api.effectExtractShapeRefusalSha512(body), null);
    assert.equal(lengthReads, 1);
  });
});
