// Measures COSE_Sign1 signing and verification with SLH-DSA-SHA2-256s and
// SLH-DSA-SHAKE-256s (Ed25519 and ML-DSA-87 for comparison) and reproduces
// one deterministic COSE_Sign1 test vector per SLH-DSA parameter set.
//
// For each SLH-DSA algorithm the timed hedged signing uses a key pair
// generated for the run, and the deterministic vector uses the key pair
// from the stated seed. One key pair is used with only one signing variant.
//
// Usage: node scripts/cose-slh-dsa-256s-measure.mjs <json-output-file>
// Needs: Node.js with SLH-DSA support, and the openssl command-line tool
// (3.5 or later) on PATH. No packages.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const SIGN_RUNS = 11;
const VERIFY_RUNS = 101;
const PAYLOAD = Buffer.from("fake", "ascii"); // h'66616b65', the payload of the -12 examples
const SEED = Buffer.from(Array.from({ length: 96 }, (_, i) => i)); // SK.seed || SK.prf || PK.seed = 00 01 .. 5f
const SHA2_VECTOR_SHA256 = "8ed282890e538e624868ec169c6b8aa72172a9cc14418672e456b1270289012a";
const SHAKE_VECTOR_SHA256 = "ae4f69abb068fdbcd22df34f9a12d0a9f017b550268a0cfb6565c973f71b741c";

const SETS = [
  { name: "SLH-DSA-SHA2-256s", ossl: "SLH-DSA-SHA2-256s", node: "slh-dsa-sha2-256s", alg: -65537, vectorSha256: SHA2_VECTOR_SHA256 },
  { name: "SLH-DSA-SHAKE-256s", ossl: "SLH-DSA-SHAKE-256s", node: "slh-dsa-shake-256s", alg: -65538, vectorSha256: SHAKE_VECTOR_SHA256 },
];

// ---- minimal deterministic CBOR (RFC 8949) for the few shapes needed ----
function head(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  if (n < 0x100000000) { const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b; }
  throw new Error("length too large");
}
const int = (v) => (v >= 0 ? head(0, v) : head(1, -1 - v));
const bstr = (b) => Buffer.concat([head(2, b.length), b]);
const tstr = (s) => { const b = Buffer.from(s, "utf8"); return Buffer.concat([head(3, b.length), b]); };
const array = (items) => Buffer.concat([head(4, items.length), ...items]);
const map = (pairs) => Buffer.concat([head(5, pairs.length), ...pairs.flat()]);
const tag = (t, item) => Buffer.concat([head(6, t), item]);

function cose(alg) {
  const protectedBytes = map([[int(1), int(alg)]]);
  const tbs = array([tstr("Signature1"), bstr(protectedBytes), bstr(Buffer.alloc(0)), bstr(PAYLOAD)]);
  const sign1 = (sig) => tag(18, array([bstr(protectedBytes), map([]), bstr(PAYLOAD), bstr(sig)]));
  return { protectedBytes, tbs, sign1 };
}

const ms = (ns) => Number(ns) / 1e6;
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s[(s.length - 1) / 2]; };
const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");
const keyId = (pub) => sha256(pub).slice(0, 16);

function asBytes(value) {
  if (value instanceof Uint8Array) return Buffer.from(value);
  throw new Error("public key must be a byte array");
}

function sameBytes(a, b) {
  const left = asBytes(a);
  const right = asBytes(b);
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

/**
 * Refuse mixed SLH-DSA key use. Public keys are full byte arrays.
 * Throws naming the algorithm.
 */
export function checkSlhKeySeparation(input) {
  const runKeys = input?.runKeys;
  const vectorKeys = input?.vectorKeys;
  const uses = input?.uses;
  if (!Array.isArray(runKeys) || !Array.isArray(vectorKeys) || !Array.isArray(uses)) {
    throw new Error("SLH-DSA key separation needs runKeys, vectorKeys and uses");
  }
  for (const run of runKeys) {
    for (const vector of vectorKeys) {
      if (sameBytes(run.publicKey, vector.publicKey)) {
        throw new Error(`${run.algorithm}: run public key equals the vector public key of ${vector.algorithm}`);
      }
    }
  }
  for (const use of uses) {
    if (use.path === "hedged" && use.role !== "run") {
      throw new Error(`${use.algorithm}: vector key given to the hedged signing path`);
    }
    if (use.path === "deterministic" && use.role !== "vector") {
      throw new Error(`${use.algorithm}: run key given to the deterministic signing path`);
    }
    if (use.path === "hedged") {
      for (const vector of vectorKeys) {
        if (sameBytes(use.publicKey, vector.publicKey)) {
          throw new Error(`${use.algorithm}: vector key given to the hedged signing path`);
        }
      }
    }
    if (use.path === "deterministic") {
      for (const run of runKeys) {
        if (sameBytes(use.publicKey, run.publicKey)) {
          throw new Error(`${use.algorithm}: run key given to the deterministic signing path`);
        }
      }
    }
  }
}

function measure(name, alg, privateKey, publicKey) {
  const { tbs, sign1 } = cose(alg);
  const signTimes = [];
  const sigs = [];
  for (let i = 0; i < SIGN_RUNS; i += 1) {
    const t0 = process.hrtime.bigint();
    const sig = crypto.sign(null, tbs, privateKey);
    signTimes.push(ms(process.hrtime.bigint() - t0));
    sigs.push(sig);
  }
  const verifyTimes = [];
  let verifiedAll = true;
  for (let i = 0; i < VERIFY_RUNS; i += 1) {
    const t0 = process.hrtime.bigint();
    const ok = crypto.verify(null, tbs, publicKey, sigs[0]);
    verifyTimes.push(ms(process.hrtime.bigint() - t0));
    if (!ok) verifiedAll = false;
  }
  const allSignaturesVerify = sigs.every((s) => crypto.verify(null, tbs, publicKey, s));
  const distinctSignatures = new Set(sigs.map((s) => s.toString("hex"))).size;
  const pub = publicKey.export({ format: "raw-public" });
  return {
    name, alg, signRuns: SIGN_RUNS, verifyRuns: VERIFY_RUNS,
    signMedianMs: median(signTimes), signMinMs: Math.min(...signTimes), signMaxMs: Math.max(...signTimes),
    verifyMedianMs: median(verifyTimes), verifyMinMs: Math.min(...verifyTimes), verifyMaxMs: Math.max(...verifyTimes),
    timedVerificationsAllTrue: verifiedAll, allSignaturesVerify, distinctSignatures,
    publicKeyBytes: pub.length, signatureBytes: sigs[0].length, coseSign1Bytes: sign1(sigs[0]).length,
    sampleSignature: sigs[0],
  };
}

function writePem(file, key, kind) {
  const pem = key.export({ type: kind, format: "pem" });
  fs.writeFileSync(file, pem);
}

async function main() {
  const outFile = process.argv[2];
  if (!outFile) throw new Error("usage: node scripts/cose-slh-dsa-256s-measure.mjs <json-output-file>");

  const work = fs.mkdtempSync(path.join(os.tmpdir(), "slh-256s-"));
  try {
    const run = (args, opts = {}) => execFileSync("openssl", args, { encoding: "utf8", ...opts });
    const loadAverage = os.loadavg();
    const env = {
      node: process.version,
      nodeOpenssl: process.versions.openssl,
      opensslCli: run(["version"]).trim(),
      platform: `${os.platform()} ${os.release()} ${os.arch()}`,
      cpu: os.cpus()[0].model,
      logicalCpus: os.cpus().length,
      loadAverage,
    };

    const generated = [];
    for (const set of SETS) {
      const vectorKeyPem = path.join(work, `${set.node}.vector.pem`);
      const vectorPubPem = path.join(work, `${set.node}.vector.pub.pem`);
      run(["genpkey", "-algorithm", set.ossl, "-pkeyopt", `hexseed:${SEED.toString("hex")}`, "-out", vectorKeyPem]);
      run(["pkey", "-in", vectorKeyPem, "-pubout", "-out", vectorPubPem]);
      const vectorPrivateKey = crypto.createPrivateKey(fs.readFileSync(vectorKeyPem));
      const vectorPublicKey = crypto.createPublicKey(fs.readFileSync(vectorPubPem));
      if (vectorPrivateKey.asymmetricKeyType !== set.node) {
        throw new Error(`unexpected vector key type ${vectorPrivateKey.asymmetricKeyType}`);
      }

      const runPair = crypto.generateKeyPairSync(set.node);
      if (runPair.privateKey.asymmetricKeyType !== set.node) {
        throw new Error(`unexpected run key type ${runPair.privateKey.asymmetricKeyType}`);
      }
      const runKeyPem = path.join(work, `${set.node}.run.pem`);
      const runPubPem = path.join(work, `${set.node}.run.pub.pem`);
      writePem(runKeyPem, runPair.privateKey, "pkcs8");
      writePem(runPubPem, runPair.publicKey, "spki");

      generated.push({
        set,
        vectorKeyPem,
        vectorPubPem,
        vectorPrivateKey,
        vectorPublicKey,
        runPrivateKey: runPair.privateKey,
        runPublicKey: runPair.publicKey,
        runPubPem,
        runPub: runPair.publicKey.export({ format: "raw-public" }),
        vectorPub: vectorPublicKey.export({ format: "raw-public" }),
        vectorPriv: vectorPrivateKey.export({ format: "raw-private" }),
      });
    }

    checkSlhKeySeparation({
      runKeys: generated.map((g) => ({ algorithm: g.set.name, publicKey: g.runPub })),
      vectorKeys: generated.map((g) => ({ algorithm: g.set.name, publicKey: g.vectorPub })),
      uses: generated.flatMap((g) => [
        { algorithm: g.set.name, path: "hedged", role: "run", publicKey: g.runPub },
        { algorithm: g.set.name, path: "deterministic", role: "vector", publicKey: g.vectorPub },
      ]),
    });

    const results = [];
    const vectors = [];
    const keyUse = [];
    const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
    const fixture = JSON.parse(fs.readFileSync(path.join(root, "tests", "fixtures", "cose-slh-dsa-256s-00-vector.json"), "utf8"));

    for (const g of generated) {
      const { set } = g;
      const seedPrefixOk = g.vectorPriv.subarray(0, 96).equals(SEED)
        && g.vectorPub.subarray(0, 32).equals(SEED.subarray(64, 96))
        && g.vectorPriv.subarray(64, 128).equals(g.vectorPub);

      const m = measure(set.name, set.alg, g.runPrivateKey, g.runPublicKey);

      const { tbs, protectedBytes, sign1 } = cose(set.alg);
      const tbsFile = path.join(work, `${set.node}.tbs`);
      fs.writeFileSync(tbsFile, tbs);
      const verifyCli = (pubPem, sigFile) => {
        try {
          run(["pkeyutl", "-verify", "-pubin", "-inkey", pubPem, "-rawin", "-in", tbsFile, "-sigfile", sigFile], { stdio: "pipe" });
          return true;
        } catch {
          return false;
        }
      };
      const nodeSigFile = path.join(work, `${set.node}.node.sig`);
      fs.writeFileSync(nodeSigFile, m.sampleSignature);
      const nodeSignatureVerifiedByCli = verifyCli(g.runPubPem, nodeSigFile);

      const det1 = path.join(work, `${set.node}.det1.sig`);
      const det2 = path.join(work, `${set.node}.det2.sig`);
      for (const f of [det1, det2]) {
        run(["pkeyutl", "-sign", "-inkey", g.vectorKeyPem, "-rawin", "-in", tbsFile, "-out", f, "-pkeyopt", "deterministic:1"]);
      }
      const sig = fs.readFileSync(det1);
      const deterministicRepeatIdentical = sig.equals(fs.readFileSync(det2));
      const vectorVerifiedByNode = crypto.verify(null, tbs, g.vectorPublicKey, sig);
      const vectorVerifiedByCli = verifyCli(g.vectorPubPem, det1);
      const flipped = Buffer.from(sig); flipped[flipped.length - 1] ^= 0x01;
      const flippedFile = path.join(work, `${set.node}.flipped.sig`);
      fs.writeFileSync(flippedFile, flipped);
      const flippedRejectedByNode = !crypto.verify(null, tbs, g.vectorPublicKey, flipped);
      const flippedRejectedByCli = !verifyCli(g.vectorPubPem, flippedFile);
      const coseSign1 = sign1(sig);
      const coseSign1Sha256 = sha256(coseSign1);

      if (coseSign1Sha256 !== set.vectorSha256) {
        throw new Error(`${set.name}: COSE_Sign1 SHA-256 ${coseSign1Sha256} differs from the -00 vector ${set.vectorSha256}`);
      }
      if (set.alg === -65537) {
        if (g.vectorPub.toString("hex") !== fixture.pub) throw new Error(`${set.name}: public key differs from tests/fixtures/cose-slh-dsa-256s-00-vector.json`);
        if (tbs.toString("hex") !== fixture.tbs) throw new Error(`${set.name}: to-be-signed bytes differ from tests/fixtures/cose-slh-dsa-256s-00-vector.json`);
        if (sig.toString("hex") !== fixture.sig) throw new Error(`${set.name}: signature differs from tests/fixtures/cose-slh-dsa-256s-00-vector.json`);
      }
      if (!seedPrefixOk || !deterministicRepeatIdentical || !vectorVerifiedByNode || !vectorVerifiedByCli
        || !flippedRejectedByNode || !flippedRejectedByCli || !nodeSignatureVerifiedByCli
        || !m.timedVerificationsAllTrue || !m.allSignaturesVerify) {
        throw new Error(`${set.name}: a measurement or vector check failed`);
      }

      delete m.sampleSignature;
      results.push({
        ...m,
        signing: "hedged",
        nodeSignatureVerifiedByCli,
      });
      const runId = keyId(g.runPub);
      const vectorId = keyId(g.vectorPub);
      keyUse.push({
        algorithm: set.name,
        hedged: { role: "run", key: runId },
        deterministic: { role: "vector", key: vectorId },
      });
      vectors.push({
        name: set.name,
        alg: set.alg,
        publicKeySha256Prefix: vectorId,
        payloadHex: PAYLOAD.toString("hex"),
        protectedHex: protectedBytes.toString("hex"),
        toBeSignedHex: tbs.toString("hex"),
        signatureBytes: sig.length,
        coseSign1Bytes: coseSign1.length,
        coseSign1Sha256,
        fixtureStatus: set.alg === -65537 ? "matched" : "not_available",
        checks: {
          seedPrefixOk,
          deterministicRepeatIdentical,
          vectorVerifiedByNode,
          vectorVerifiedByCli,
          flippedRejectedByNode,
          flippedRejectedByCli,
        },
      });
    }

    for (const [name, type, alg] of [["Ed25519", "ed25519", -19], ["ML-DSA-87", "ml-dsa-87", -50]]) {
      const { privateKey, publicKey } = crypto.generateKeyPairSync(type);
      const m = measure(name, alg, privateKey, publicKey);
      delete m.sampleSignature;
      results.push({
        ...m,
        signing: name === "Ed25519" ? "deterministic by definition" : "library default",
      });
    }

    const report = { env, results, keyUse, vectors };
    fs.writeFileSync(outFile, JSON.stringify(report, null, 2) + "\n");

    console.log("| algorithm | alg | sign median ms (min-max) | verify median ms (min-max) | pub B | sig B | COSE_Sign1 B | checks |");
    console.log("|---|---|---|---|---|---|---|---|");
    for (const r of results) {
      const checks = `timed-verify-ok=${r.timedVerificationsAllTrue} all-sigs-verify=${r.allSignaturesVerify} distinct=${r.distinctSignatures}/${r.signRuns}`
        + (r.nodeSignatureVerifiedByCli === undefined ? "" : ` cli-verifies-node-sig=${r.nodeSignatureVerifiedByCli}`)
        + ` signing=${r.signing}`;
      console.log(`| ${r.name} | ${r.alg} | ${r.signMedianMs.toFixed(3)} (${r.signMinMs.toFixed(3)}-${r.signMaxMs.toFixed(3)}) | ${r.verifyMedianMs.toFixed(3)} (${r.verifyMinMs.toFixed(3)}-${r.verifyMaxMs.toFixed(3)}) | ${r.publicKeyBytes} | ${r.signatureBytes} | ${r.coseSign1Bytes} | ${checks} |`);
    }
    for (const k of keyUse) {
      console.log(`${k.algorithm}: hedged signing used run key ${k.hedged.key}; deterministic signing used vector key ${k.deterministic.key}`);
    }
    console.log("Ed25519 signing is deterministic by definition.");
    for (const v of vectors) {
      console.log(`vector ${v.name}: COSE_Sign1 ${v.coseSign1Bytes} bytes, SHA-256 ${v.coseSign1Sha256}`);
      console.log(`  checks ${JSON.stringify(v.checks)}`);
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

const invoked = Boolean(process.argv[1]) && fileURLToPath(import.meta.url) === process.argv[1];
if (invoked) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
