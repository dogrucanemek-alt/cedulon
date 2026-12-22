import { execFileSync } from "node:child_process";

/** Not a secret. Scopes this app's blobs away from other CurrentUser data. */
export const DPAPI_ENTROPY = "cedulon-state-v1";

type ProtectFn = (pem: string) => string;
type UnprotectFn = (blob: string) => string;

export type UnprotectFailureKind =
  | "unsupported-platform"
  | "not-a-string"
  | "spawn-error"
  | "timeout"
  | "exit-error"
  | "output-not-base64"
  | "wrong-text";

export type UnprotectResult =
  | { ok: true; pem: string }
  | { ok: false; kind: UnprotectFailureKind; reason: string };

type ExecErrorLike = Error & {
  code?: string | number | null;
  status?: number | null;
  signal?: string | null;
  stderr?: string | Buffer | null;
};

/**
 * FullyQualifiedErrorId values printed by the protect and unprotect commands
 * on this Windows host for empty input, text that is not base64, base64 that
 * is not a DPAPI blob, and a blob protected under other entropy.
 */
const LISTED_POWERSHELL_ERROR_IDS = new Set([
  "FormatException",
  "ArgumentNullException",
  "CryptographicException",
]);

let protectOverride: ProtectFn | null = null;
let unprotectOverride: UnprotectFn | null = null;
let spawnCount = 0;

export function setProtectForTests(fn: ProtectFn | null): void {
  protectOverride = fn;
}

export function setUnprotectForTests(fn: UnprotectFn | null): void {
  unprotectOverride = fn;
}

export function dpapiSpawnCount(): number {
  return spawnCount;
}

export function resetDpapiSpawnCount(): void {
  spawnCount = 0;
}

const PROTECT_COMMAND = [
  "Add-Type -AssemblyName System.Security",
  `$e = [System.Text.Encoding]::UTF8.GetBytes('${DPAPI_ENTROPY}')`,
  "$b = [Convert]::FromBase64String(([Console]::In.ReadToEnd().Trim()))",
  "$p = [System.Security.Cryptography.ProtectedData]::Protect($b, $e, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
  "[Convert]::ToBase64String($p)",
].join("; ");

const UNPROTECT_COMMAND = [
  "Add-Type -AssemblyName System.Security",
  `$e = [System.Text.Encoding]::UTF8.GetBytes('${DPAPI_ENTROPY}')`,
  "$b = [Convert]::FromBase64String(([Console]::In.ReadToEnd().Trim()))",
  "$p = [System.Security.Cryptography.ProtectedData]::Unprotect($b, $e, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
  "[Convert]::ToBase64String($p)",
].join("; ");

function execPowerShell(command: string, stdinB64: string): string {
  spawnCount += 1;
  return execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], {
    input: stdinB64,
    encoding: "utf8",
    timeout: 15_000,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function runPowerShell(command: string, stdinB64: string): string {
  const out = execPowerShell(command, stdinB64);
  const blob = out.trim();
  if (!/^[A-Za-z0-9+/]+=*$/.test(blob) || blob.length === 0) {
    throw new Error("cedulon-dpapi-output");
  }
  return blob;
}

function stderrText(stderr: string | Buffer | null | undefined): string {
  if (Buffer.isBuffer(stderr)) {
    return stderr.toString("utf8");
  }
  if (typeof stderr === "string") {
    return stderr;
  }
  return "";
}

function firstFullyQualifiedErrorId(stderr: string): string | null {
  const match = /FullyQualifiedErrorId\s*:\s*([A-Za-z0-9_.,-]+)/.exec(stderr);
  return match?.[1] ?? null;
}

function exitErrorReason(status: number, stderr: string | Buffer | null | undefined): string {
  const raw = stderrText(stderr);
  if (raw.trim().length === 0) {
    return `exit ${status}`;
  }
  const errorId = firstFullyQualifiedErrorId(raw);
  if (errorId === null) {
    return `exit ${status}`;
  }
  if (LISTED_POWERSHELL_ERROR_IDS.has(errorId)) {
    return `exit ${status} (${errorId})`;
  }
  return `exit ${status} (other)`;
}

function classifyExecError(err: unknown): { kind: UnprotectFailureKind; reason: string } {
  const e = (err && typeof err === "object" ? err : {}) as ExecErrorLike;
  if (e.code === "ETIMEDOUT") {
    return { kind: "timeout", reason: "timeout" };
  }
  if (typeof e.status === "number" && e.status !== 0) {
    return {
      kind: "exit-error",
      reason: exitErrorReason(e.status, e.stderr),
    };
  }
  if (typeof e.signal === "string" && e.signal.length > 0) {
    return { kind: "spawn-error", reason: `spawn-error (signal ${e.signal})` };
  }
  if (typeof e.code === "string" && /^[A-Za-z0-9_-]+$/.test(e.code)) {
    return { kind: "spawn-error", reason: `spawn-error (${e.code})` };
  }
  return { kind: "spawn-error", reason: "spawn-error" };
}

export function protectPrivatePem(pem: string): string | null {
  if (protectOverride) {
    return protectOverride(pem);
  }
  if (process.platform !== "win32") {
    return null;
  }
  try {
    return runPowerShell(PROTECT_COMMAND, Buffer.from(pem, "utf8").toString("base64"));
  } catch {
    return null;
  }
}

export function unprotectPrivatePemDetailed(blob: unknown): UnprotectResult {
  try {
    if (typeof blob !== "string") {
      return { ok: false, kind: "not-a-string", reason: "not-a-string" };
    }
    const snapshot = blob;
    if (!unprotectOverride && process.platform !== "win32") {
      return { ok: false, kind: "unsupported-platform", reason: "unsupported-platform" };
    }
    const trimmed = snapshot.trim();
    let raw: unknown;
    try {
      raw = unprotectOverride ? unprotectOverride(trimmed) : execPowerShell(UNPROTECT_COMMAND, trimmed);
    } catch (err) {
      const failure = classifyExecError(err);
      return { ok: false, kind: failure.kind, reason: failure.reason };
    }
    if (typeof raw !== "string") {
      return { ok: false, kind: "output-not-base64", reason: "output-not-base64" };
    }
    const pemB64 = raw.trim();
    if (pemB64.length === 0) {
      return { ok: false, kind: "output-not-base64", reason: "output-not-base64 (empty)" };
    }
    if (!/^[A-Za-z0-9+/]+=*$/.test(pemB64)) {
      return { ok: false, kind: "output-not-base64", reason: "output-not-base64" };
    }
    const pem = Buffer.from(pemB64, "base64").toString("utf8");
    if (!pem.includes("PRIVATE KEY")) {
      return { ok: false, kind: "wrong-text", reason: "wrong-text" };
    }
    return { ok: true, pem };
  } catch {
    return { ok: false, kind: "spawn-error", reason: "spawn-error" };
  }
}

export function unprotectPrivatePem(blob: unknown): string | null {
  try {
    const result = unprotectPrivatePemDetailed(blob);
    return result.ok ? result.pem : null;
  } catch {
    return null;
  }
}
