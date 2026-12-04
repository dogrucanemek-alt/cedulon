/**
 * Isolated probe process. The parent passes verify, sign, or both as argv
 * when it wants the test fault. This file never clears a cached result
 * and does not read the environment.
 */
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CTY_RECEIPT,
  createHybridPolicy,
  fixtureEd25519Pems,
  pemPqSigner,
  pqProbeStatus,
  setPqProbeFaultForTests,
  pqRuntimeAccounting,
  signCoseSign1,
  verifyCoseSign1,
} from "@cedulon/cose";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pins = JSON.parse(readFileSync(join(root, "interop", "pq", "v1", "go-pins.json"), "utf8")) as {
  ed25519SpkiPem: string;
  mlDsa87SpkiPem: string;
};

function config() {
  const pair = { ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem };
  return {
    mode: "hybrid" as const,
    issuerId: "probe",
    receiptPairs: [pair],
    checkpointPairs: [pair],
  };
}

function dummyPkcs8(): string {
  const prefix = Buffer.from("3034020100300b060960864801650304031304228020", "hex");
  const der = Buffer.concat([prefix, Buffer.alloc(32, 9)]);
  const body = der.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${body.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

function messageOf(fn: () => void): string {
  try {
    fn();
    return "";
  } catch (err) {
    return err instanceof Error ? err.message : "throw";
  }
}

const faultArg = process.argv[3];
if (faultArg === "verify" || faultArg === "sign" || faultArg === "both") {
  setPqProbeFaultForTests(faultArg);
}

const mode = process.argv[2];
if (mode === "import") {
  console.log(JSON.stringify({ status: pqProbeStatus() }));
} else if (mode === "classic") {
  const keys = fixtureEd25519Pems();
  const cose = signCoseSign1(Uint8Array.from([0xa0]), keys.privateKeyPem, CTY_RECEIPT);
  console.log(JSON.stringify({
    ok: verifyCoseSign1(cose, keys.publicKeyPem, CTY_RECEIPT),
    status: pqProbeStatus(),
  }));
} else if (mode === "fault-verify" || mode === "cache-verify") {
  const first = createHybridPolicy(config());
  const second = createHybridPolicy(config());
  console.log(JSON.stringify({
    first: first.ok ? { ok: true } : { ok: false, code: first.code, detail: first.detail },
    second: second.ok ? { ok: true } : { ok: false, code: second.code, detail: second.detail },
    accounting: pqRuntimeAccounting(),
  }));
} else if (mode === "fault-sign") {
  const pem = dummyPkcs8();
  const first = messageOf(() => pemPqSigner(pem, pins.mlDsa87SpkiPem));
  const second = messageOf(() => pemPqSigner(pem, pins.mlDsa87SpkiPem));
  console.log(JSON.stringify({ first, second, accounting: pqRuntimeAccounting() }));
} else if (mode === "cache-sign") {
  const [major, minor] = process.versions.node.split(".").map((part) => Number(part));
  const live = major! > 24 || (major === 24 && minor! >= 6);
  if (!live) {
    const pem = dummyPkcs8();
    const first = messageOf(() => pemPqSigner(pem, pins.mlDsa87SpkiPem));
    const second = messageOf(() => pemPqSigner(pem, pins.mlDsa87SpkiPem));
    console.log(JSON.stringify({ live, first, second, accounting: pqRuntimeAccounting() }));
  } else {
    const generate = generateKeyPairSync as unknown as (
      type: "ml-dsa-87",
    ) => { publicKey: KeyObject; privateKey: KeyObject };
    const { publicKey, privateKey } = generate("ml-dsa-87");
    const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    pemPqSigner(privatePem, publicPem);
    pemPqSigner(privatePem, publicPem);
    console.log(JSON.stringify({ live, first: "", second: "", accounting: pqRuntimeAccounting() }));
  }
} else {
  console.error(`unknown mode ${mode}`);
  process.exit(2);
}
