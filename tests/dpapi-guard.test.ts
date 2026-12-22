import { strict as assert } from "node:assert";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";

import { CedulonSession } from "../packages/mcp-server/src/session.ts";
import { generateReceiptKeys, verifyReceipt } from "@cedulon/receipts";
import { tempDir } from "./helpers/temp-dir.ts";

function statePath(t: TestContext): string {
  return join(tempDir(t, "cedulon-dpapi-"), "state.json");
}

function spend(session: CedulonSession, n: string, t = 1) {
  return session.spend({ amount: "1", currency: "USD", payee: "payee-1", nonce: n.padEnd(16, "-") }, t);
}

function writeBareState(path: string, keys: Record<string, string>): Buffer {
  const body = `${JSON.stringify({
    version: 1,
    nextDecision: 1,
    keys,
    receipts: [],
    settlements: [],
    checkpoints: [],
    usedNonces: [],
    consumedDecisions: [],
    counters: { windowStartMs: 0, allowedCount: 0, allowedSum: "0" },
  })}\n`;
  writeFileSync(path, body);
  return Buffer.from(body);
}

describe("DPAPI protects the private key field, not the file", () => {
  it("RED then GREEN: a Windows save stores a blob and no PEM; POSIX is unchanged", (t) => {
    const path = statePath(t);
    const session = new CedulonSession({ statePath: path });
    assert.equal(spend(session, "n0").ok, true);
    const raw = readFileSync(path, "utf8");
    const saved = JSON.parse(raw) as {
      keys: { receiptPrivatePem?: string; receiptPrivateDpapi?: string };
    };

    if (process.platform === "win32") {
      assert.equal(saved.keys.receiptPrivatePem, undefined, "the PEM field is gone from disk");
      assert.equal(typeof saved.keys.receiptPrivateDpapi, "string");
      assert.ok((saved.keys.receiptPrivateDpapi ?? "").length > 0);
      assert.equal(raw.includes("-----BEGIN PRIVATE KEY-----"), false);
      assert.equal(session.stateProtection(), "encrypted-at-rest");
    } else {
      assert.ok(saved.keys.receiptPrivatePem?.includes("PRIVATE KEY"));
      assert.equal(saved.keys.receiptPrivateDpapi, undefined);
      assert.equal(session.stateProtection(), "owner-only");
    }
  });

  it("RED then GREEN: a new session loads the blob and can sign", (t) => {
    const path = statePath(t);
    const first = new CedulonSession({ statePath: path });
    assert.equal(spend(first, "n0").ok, true);
    const restarted = new CedulonSession({
      statePath: path,
      keys: first.keys,
      policy: first.engine.policy,
    });
    const out = spend(restarted, "n1", 2);
    assert.equal(out.ok, true);
    if (out.ok) {
      assert.equal(verifyReceipt(out.receipt, restarted.keys.receiptPublicPem), true);
    }
    if (process.platform === "win32") {
      assert.equal(restarted.stateProtection(), "encrypted-at-rest");
    }
  });

  it("RED then GREEN: a bad blob is refused by name and the file is not replaced", (t) => {
    const path = statePath(t);
    const pub = generateReceiptKeys().publicKeyPem;
    const before = writeBareState(path, {
      receiptPublicPem: pub,
      receiptPrivateDpapi: "not-a-dpapi-blob",
    });
    assert.throws(() => new CedulonSession({ statePath: path }), /cedulon-state-key-unreadable/);
    assert.deepEqual(readFileSync(path), before, "a refused open must not mint a replacement key");
  });

  it("RED then GREEN: once a blob is on disk, a later save cannot write the PEM", async (t) => {
    if (process.platform !== "win32") {
      return;
    }
    const path = statePath(t);
    const session = new CedulonSession({ statePath: path });
    assert.equal(spend(session, "n0").ok, true);
    const { setProtectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    setProtectForTests(() => {
      throw new Error("dpapi-broken-for-test");
    });
    try {
      assert.equal(spend(session, "n1", 2).ok, true);
      const raw = readFileSync(path, "utf8");
      const saved = JSON.parse(raw) as { keys: { receiptPrivatePem?: string; receiptPrivateDpapi?: string } };
      assert.equal(saved.keys.receiptPrivatePem, undefined);
      assert.ok(saved.keys.receiptPrivateDpapi);
      assert.equal(raw.includes("-----BEGIN PRIVATE KEY-----"), false);
    } finally {
      setProtectForTests(null);
    }
  });

  it("POSIX never spawns PowerShell", async (t) => {
    if (process.platform === "win32") {
      return;
    }
    const { dpapiSpawnCount, resetDpapiSpawnCount } = await import("../packages/mcp-server/src/dpapi.ts");
    resetDpapiSpawnCount();
    const path = statePath(t);
    const session = new CedulonSession({ statePath: path });
    assert.equal(spend(session, "n0").ok, true);
    new CedulonSession({ statePath: path, keys: session.keys, policy: session.engine.policy });
    assert.equal(dpapiSpawnCount(), 0);
  });

  it("RED then GREEN: a clear PEM file still loads; Windows upgrades it on the first save", (t) => {
    const path = statePath(t);
    const keys = generateReceiptKeys();
    writeBareState(path, {
      receiptPublicPem: keys.publicKeyPem,
      receiptPrivatePem: keys.privateKeyPem,
    });
    const loaded = new CedulonSession({ statePath: path });
    assert.equal(loaded.keys.receiptPublicPem, keys.publicKeyPem);
    if (process.platform === "win32") {
      assert.equal(loaded.stateProtection(), "unprotected-on-this-platform", "upgrade has not been written yet");
      assert.equal(spend(loaded, "n0").ok, true);
      const raw = readFileSync(path, "utf8");
      const saved = JSON.parse(raw) as { keys: { receiptPrivatePem?: string; receiptPrivateDpapi?: string } };
      assert.equal(saved.keys.receiptPrivatePem, undefined);
      assert.ok(saved.keys.receiptPrivateDpapi);
      assert.equal(loaded.stateProtection(), "encrypted-at-rest");
    } else {
      assert.equal(spend(loaded, "n0").ok, true);
      const saved = JSON.parse(readFileSync(path, "utf8")) as { keys: { receiptPrivatePem?: string } };
      assert.ok(saved.keys.receiptPrivatePem?.includes("PRIVATE KEY"));
    }
  });
});

describe("unprotect failure reasons stay key-free and do not retry refused decryption", () => {
  type ExecErrorLike = Error & {
    code?: string | null;
    status?: number | null;
    signal?: string | null;
    stderr?: string | Buffer | null;
  };

  function makeExecError(
    message: string,
    props: { code?: string | null; status?: number | null; signal?: string | null; stderr?: string | Buffer | null },
  ): ExecErrorLike {
    const err = new Error(message) as ExecErrorLike;
    err.code = props.code;
    err.status = props.status;
    err.signal = props.signal;
    err.stderr = props.stderr;
    return err;
  }

  const DPAPI_BLOB_HEADER = Buffer.from([
    0x01, 0x00, 0x00, 0x00,
    0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb,
    0x01,
  ]);

  function dpapiTestBlob(suffix: string): string {
    return `${DPAPI_BLOB_HEADER.toString("base64")}${suffix}`;
  }

  function catchError(fn: () => unknown): Error {
    try {
      fn();
    } catch (err) {
      assert.ok(err instanceof Error);
      return err;
    }
    assert.fail("expected call to throw");
  }

  it("RED then GREEN: spawn error keeps the errno code and does not alter the state file", async (t) => {
    const { setUnprotectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    const path = statePath(t);
    const pub = generateReceiptKeys().publicKeyPem;
    const before = writeBareState(path, {
      receiptPublicPem: pub,
      receiptPrivateDpapi: dpapiTestBlob("spawnTestBlob0000"),
    });
    let attempts = 0;
    setUnprotectForTests(() => {
      attempts += 1;
      throw makeExecError("spawnSync powershell.exe ENOENT", { code: "ENOENT", status: null, signal: null });
    });
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.match(err.message, /^cedulon-state-key-unreadable: spawn-error \(ENOENT\)$/);
      assert.equal(attempts, 1);
      assert.deepEqual(readFileSync(path), before);
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: timeout reports timeout and does not alter the state file", async (t) => {
    const { setUnprotectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    const path = statePath(t);
    const pub = generateReceiptKeys().publicKeyPem;
    const before = writeBareState(path, {
      receiptPublicPem: pub,
      receiptPrivateDpapi: "AQAAANCMnd8BFdERjHoAwE/Cl+sBtimeoutTestBlob00",
    });
    let attempts = 0;
    setUnprotectForTests(() => {
      attempts += 1;
      throw makeExecError("spawnSync powershell.exe ETIMEDOUT", {
        code: "ETIMEDOUT",
        status: null,
        signal: "SIGTERM",
      });
    });
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.match(err.message, /^cedulon-state-key-unreadable: timeout$/);
      assert.equal(attempts, 1);
      assert.deepEqual(readFileSync(path), before);
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: refused decryption reports exit 1 (CryptographicException) and is not retried", async (t) => {
    const { setUnprotectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    const path = statePath(t);
    const pub = generateReceiptKeys().publicKeyPem;
    const before = writeBareState(path, {
      receiptPublicPem: pub,
      receiptPrivateDpapi: "AQAAANCMnd8BFdERjHoAwE/Cl+sBrefusedTestBlob00",
    });
    let attempts = 0;
    setUnprotectForTests(() => {
      attempts += 1;
      throw makeExecError("Command failed", {
        status: 1,
        signal: null,
        stderr: [
          'Exception calling "Unprotect" with "3" argument(s): "Key not valid for use in specified state."',
          "At line:1 char:175",
          "    + CategoryInfo          : NotSpecified: (:) [], MethodInvocationException",
          "    + FullyQualifiedErrorId : CryptographicException",
        ].join("\r\n"),
      });
    });
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.equal(err.message, "cedulon-state-key-unreadable: exit 1 (CryptographicException)");
      assert.equal(attempts, 1, "a refused decryption must fail on the first attempt without retry");
      assert.deepEqual(readFileSync(path), before);
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: non-zero exit with empty stderr keeps the exit code", async (t) => {
    const { setUnprotectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    const path = statePath(t);
    const pub = generateReceiptKeys().publicKeyPem;
    const before = writeBareState(path, {
      receiptPublicPem: pub,
      receiptPrivateDpapi: dpapiTestBlob("emptyStderrBlob00"),
    });
    setUnprotectForTests(() => {
      throw makeExecError("Command failed", { status: -1073741502, signal: null, stderr: "" });
    });
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.equal(err.message, "cedulon-state-key-unreadable: exit -1073741502");
      assert.deepEqual(readFileSync(path), before);
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: non-base64 or empty output reports output-not-base64 without leaking stdout", async (t) => {
    const { setUnprotectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    const keys = generateReceiptKeys();
    const pemBody = keys.privateKeyPem.split(/\r?\n/).find((l) => l && !l.startsWith("-----")) ?? "";
    assert.ok(pemBody.length >= 20);
    const path = statePath(t);
    writeBareState(path, {
      receiptPublicPem: keys.publicKeyPem,
      receiptPrivateDpapi: dpapiTestBlob("notB64TestBlob000"),
    });

    setUnprotectForTests(() => `unexpected! ${keys.privateKeyPem}`);
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.match(err.message, /^cedulon-state-key-unreadable: output-not-base64$/);
      assert.equal(err.message.includes("PRIVATE KEY"), false);
      assert.equal(err.message.includes(pemBody), false);
    } finally {
      setUnprotectForTests(null);
    }

    setUnprotectForTests(() => "   \r\n");
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.match(err.message, /^cedulon-state-key-unreadable: output-not-base64 \(empty\)$/);
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: decrypted base64 without a PEM header reports wrong-text without leaking text", async (t) => {
    const { setUnprotectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    const path = statePath(t);
    const pub = generateReceiptKeys().publicKeyPem;
    writeBareState(path, {
      receiptPublicPem: pub,
      receiptPrivateDpapi: "AQAAANCMnd8BFdERjHoAwE/Cl+sBwrongTextBlob0000",
    });
    const decoyPlain = "decoy-decrypted-material-9876543210";
    const decoyB64 = Buffer.from(decoyPlain, "utf8").toString("base64");
    setUnprotectForTests(() => decoyB64);
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.match(err.message, /^cedulon-state-key-unreadable: wrong-text$/);
      assert.equal(err.message.includes(decoyPlain), false);
      assert.equal(err.message.includes(decoyB64), false);
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: stderr containing PEM, base64, a wrapped blob, or a letters-only run yields only the listed id", async (t) => {
    const { setUnprotectForTests } = await import("../packages/mcp-server/src/dpapi.ts");
    const keys = generateReceiptKeys();
    const pem = keys.privateKeyPem;
    const pemBody = pem.split(/\r?\n/).find((l) => l && !l.startsWith("-----")) ?? "";
    const pemB64 = Buffer.from(pem, "utf8").toString("base64");
    const blob = `AQAAANCMnd8BFdERjHoAwE/Cl+sB${"k9M2pQ7rT4vW8zX0".repeat(8)}`;
    const wrappedBlob = blob.match(/.{1,30}/g) ?? [];
    const lettersOnly = "abcdefghijklmnopqrstuvwxyzabcd";
    assert.equal(lettersOnly.length, 30);
    assert.equal(/^[A-Za-z]+$/.test(lettersOnly), true);
    assert.ok(wrappedBlob.length >= 2);
    assert.equal(wrappedBlob[0]?.length, 30);
    const path = statePath(t);
    writeBareState(path, {
      receiptPublicPem: keys.publicKeyPem,
      receiptPrivateDpapi: blob,
    });
    setUnprotectForTests(() => {
      throw makeExecError("Command failed", {
        status: 1,
        signal: null,
        stderr: [
          `Exception calling "Unprotect": pem=${pem} b64=${pemB64} letters=${lettersOnly}`,
          wrappedBlob.join("\r\n"),
          "    + FullyQualifiedErrorId : CryptographicException",
        ].join("\r\n"),
      });
    });
    try {
      const err = catchError(() => new CedulonSession({ statePath: path }));
      assert.equal(err.message, "cedulon-state-key-unreadable: exit 1 (CryptographicException)");
      assert.equal(err.message.includes(pem), false, "error must not contain PEM");
      assert.equal(err.message.includes("PRIVATE KEY"), false, "error must not contain PEM marker");
      assert.equal(err.message.includes(pemBody), false, "error must not contain PEM body");
      assert.equal(err.message.includes(pemB64), false, "error must not contain decrypted base64");
      assert.equal(err.message.includes(pemB64.slice(0, 20)), false, "error must not contain decrypted base64 prefix");
      assert.equal(err.message.includes(blob), false, "error must not contain blob");
      assert.equal(err.message.includes(blob.slice(0, 20)), false, "error must not contain blob prefix");
      assert.equal(err.message.includes(lettersOnly), false, "error must not contain the letters-only run");
      for (const piece of wrappedBlob) {
        assert.equal(err.message.includes(piece), false, "error must not contain a 30-character blob wrap");
      }
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: an id that is not on the list gives exit 1 (other)", async () => {
    const { setUnprotectForTests, unprotectPrivatePemDetailed } = await import("../packages/mcp-server/src/dpapi.ts");
    setUnprotectForTests(() => {
      throw makeExecError("Command failed", {
        status: 1,
        signal: null,
        stderr: "    + FullyQualifiedErrorId : NotAListedDpapiErrorId\r\n",
      });
    });
    try {
      const result = unprotectPrivatePemDetailed("AQAAANCMnd8BFdERjHoAwE/Cl+sBunlistedIdBlob000");
      assert.equal(result.ok, false);
      if (!result.ok) {
        assert.equal(result.kind, "exit-error");
        assert.equal(result.reason, "exit 1 (other)");
      }
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: a stderr with text and no FullyQualifiedErrorId gives exit 1", async () => {
    const { setUnprotectForTests, unprotectPrivatePemDetailed } = await import("../packages/mcp-server/src/dpapi.ts");
    setUnprotectForTests(() => {
      throw makeExecError("Command failed", {
        status: 1,
        signal: null,
        stderr: "Exception calling Unprotect without an id line\r\n",
      });
    });
    try {
      const result = unprotectPrivatePemDetailed("AQAAANCMnd8BFdERjHoAwE/Cl+sBnoErrorIdBlob0000");
      assert.equal(result.ok, false);
      if (!result.ok) {
        assert.equal(result.kind, "exit-error");
        assert.equal(result.reason, "exit 1");
      }
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: an empty stderr gives exit 1", async () => {
    const { setUnprotectForTests, unprotectPrivatePemDetailed } = await import("../packages/mcp-server/src/dpapi.ts");
    setUnprotectForTests(() => {
      throw makeExecError("Command failed", { status: 1, signal: null, stderr: "" });
    });
    try {
      const result = unprotectPrivatePemDetailed("AQAAANCMnd8BFdERjHoAwE/Cl+sBemptyExitOneBlob00");
      assert.equal(result.ok, false);
      if (!result.ok) {
        assert.equal(result.kind, "exit-error");
        assert.equal(result.reason, "exit 1");
      }
    } finally {
      setUnprotectForTests(null);
    }
  });

  it("RED then GREEN: undefined passed to unprotectPrivatePemDetailed is a refusal and unprotectPrivatePem returns null", async () => {
    const { unprotectPrivatePem, unprotectPrivatePemDetailed } = await import("../packages/mcp-server/src/dpapi.ts");
    const detailed = unprotectPrivatePemDetailed(undefined as unknown as string);
    assert.equal(detailed.ok, false);
    if (!detailed.ok) {
      assert.equal(detailed.kind, "not-a-string");
      assert.equal(detailed.reason, "not-a-string");
    }
    assert.equal(unprotectPrivatePem(undefined as unknown as string), null);
  });

  it("RED then GREEN: a number passed to unprotectPrivatePemDetailed is a refusal and unprotectPrivatePem returns null", async () => {
    const { unprotectPrivatePem, unprotectPrivatePemDetailed } = await import("../packages/mcp-server/src/dpapi.ts");
    const detailed = unprotectPrivatePemDetailed(7 as unknown as string);
    assert.equal(detailed.ok, false);
    if (!detailed.ok) {
      assert.equal(detailed.kind, "not-a-string");
      assert.equal(detailed.reason, "not-a-string");
    }
    assert.equal(unprotectPrivatePem(7 as unknown as string), null);
  });

  it("RED then GREEN: an object passed to unprotectPrivatePemDetailed is a refusal and unprotectPrivatePem returns null", async () => {
    const { unprotectPrivatePem, unprotectPrivatePemDetailed } = await import("../packages/mcp-server/src/dpapi.ts");
    const detailed = unprotectPrivatePemDetailed({ blob: "x" } as unknown as string);
    assert.equal(detailed.ok, false);
    if (!detailed.ok) {
      assert.equal(detailed.kind, "not-a-string");
      assert.equal(detailed.reason, "not-a-string");
    }
    assert.equal(unprotectPrivatePem({ blob: "x" } as unknown as string), null);
  });

  it("RED then GREEN: a state file missing both private key fields reports missing-private-key", (t) => {
    const path = statePath(t);
    const pub = generateReceiptKeys().publicKeyPem;
    writeBareState(path, { receiptPublicPem: pub });
    const err = catchError(() => new CedulonSession({ statePath: path }));
    assert.match(err.message, /^cedulon-state-key-unreadable: missing-private-key$/);
  });
});
