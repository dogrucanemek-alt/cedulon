# PQ interop v2

Reference vectors for the Cedulon hybrid records. Private keys are not
stored: every key is derived from SHA-256 of a label below. Each vector
file states its own result in its `expected` member.

## Tool

- Go 1.27 (`go` line of `tools/pq-interop/go.mod`), standard library only
- packages: crypto/mldsa, crypto/ed25519, crypto/x509, crypto/sha256, crypto/hpke

From the repository root, in this order:

1. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . generate -set v2 -out ../../interop/pq/v2`
2. `node --experimental-strip-types tools/pq-interop/sign-node-vector.ts`
3. `node --experimental-strip-types tools/pq-interop/v2-expected.ts interop/pq/v2`
4. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . checksum -dir ../../interop/pq/v2`

`generate` writes the pins, each record directory of its table, this file,
and `SHA256SUMS`. The second command writes `node-positive.json` in each
single-record directory (not `dispute` or `sealed`): the positive file's
record signed again by the Node reference with the same
pair. Its ML-DSA-87 signature is hedged, so the command writes only a file
that is absent, and a second run does not reproduce it. The third command
writes each file's `expected` member from the TypeScript reference.
`checksum` lists every other file under `v2`, by relative path with `/`
separators, sorted, LF line ends.

## Seeds

Each seed is SHA-256 of the UTF-8 octets of its label.

| Signer | Ed25519 seed label | ML-DSA-87 seed label |
| --- | --- | --- |
| `issuer` | `cedulon-pq-v2 issuer ed25519 seed` | `cedulon-pq-v2 issuer ml-dsa-87 seed` |
| `payee` | `cedulon-pq-v2 payee ed25519 seed` | `cedulon-pq-v2 payee ml-dsa-87 seed` |
| `arbiter` | `cedulon-pq-v2 arbiter ed25519 seed` | `cedulon-pq-v2 arbiter ml-dsa-87 seed` |
| `recipient` | `cedulon-pq-v2 recipient ed25519 seed` | `cedulon-pq-v2 recipient ml-dsa-87 seed` |
| `rail` | `cedulon-pq-v2 rail ed25519 seed` | `cedulon-pq-v2 rail ml-dsa-87 seed` |
| `effect` | `cedulon-pq-v2 effect ed25519 seed` | `cedulon-pq-v2 effect ml-dsa-87 seed` |
| `manifest` | `cedulon-pq-v2 manifest ed25519 seed` | `cedulon-pq-v2 manifest ml-dsa-87 seed` |
| `decider` | `cedulon-pq-v2 decider ed25519 seed` | `cedulon-pq-v2 decider ml-dsa-87 seed` |
| `witness` | `cedulon-pq-v2 witness ed25519 seed` | `cedulon-pq-v2 witness ml-dsa-87 seed` |
| `holder` | `cedulon-pq-v2 holder ed25519 seed` | `cedulon-pq-v2 holder ml-dsa-87 seed` |
| `other` | `cedulon-pq-v2 other ed25519 seed` | `cedulon-pq-v2 other ml-dsa-87 seed` |

- KEM recipient: `cedulon-pq-v2 kem recipient seed`, the 32-octet ML-KEM-1024-P384
  private seed of the recipient. Publishing the label publishes the key,
  so that a verifier can open the sealed vectors.
- KEM ephemeral: `cedulon-pq-v2 kem ephemeral seed`, the generator's encapsulation
  randomness.

## Pins

`pins/<signer>.json` holds `ed25519SpkiPem` and `mlDsa87SpkiPem`, the
format of `v1/go-pins.json`.

| Signer | Ed25519 SPKI DER SHA-256 | ML-DSA-87 SPKI DER SHA-256 |
| --- | --- | --- |
| `issuer` | 89e02ccc36bcb23aa043ba4e6a055fb5566d039626da01495eac146b91e5e596 | cf4ee4617052baa7172b2528665617ec8a5e2e815e44e92b817f2dff76020732 |
| `payee` | d44faed14a65e934f639d10ee6b806b9f85bdb8bb5dc307999f8c47da34359bb | 52f2d0402639116290489162cbbaedfc9e9b040cf73c7af89a8a652bfa00f53d |
| `arbiter` | 6d5f2cb3447556d61c46e593133fb44710ee26c4817aa58cb499989ce13cac46 | 9ef9009d906c3e650c0d31d96e9a3915fbbe775ae4166935079d41d48600b991 |
| `recipient` | 3a62786ecf278b52a39052c470d48e33b2b952df10741df3f8d503f07fce0518 | 6a1c51adab6720f0a1e13c8c3e1f25fb0cc6c183f1303195cba382fe6dce471a |
| `rail` | 089c2db05ec5f2034cb4a57cf7662690b13aa36e371ed0d2bd0b549aae92484d | 462c8dda57ed1fb6075164e41058246ca6c6300feb111fd94a6c55ae4b7a774c |
| `effect` | 3cc4474129e1236f1ed7de03331506f5d7a8d996ca5005c8ecdf3c1155a4b3a8 | ca88e8c9d5743a237223bb6a7fd65da91c784d4a9a8a5826eea9da9e66bc7485 |
| `manifest` | 80982b062dadf2558e23bd7e8224110ae6f6ce6e772a6d662a47fbdce0f7f29d | 497ae56e7d66d363627254ba68aba95265637918fb43e268c031b35112d22554 |
| `decider` | 896a5838407b6552d2693f0746b77684d8288f93fbc54c779c51560c98e8a985 | e1595965861fbef12ed4673c148df51347ca82ff4abcda2d2714461d6ab6ae76 |
| `witness` | 67e26d4051564acdabfce16008245a309637adbfe6d8405dfc8d6f618b5fbc26 | 49faebf705ec20c6e9359211c71a663021f40da161785e2f8805136d45bc6c3a |
| `holder` | c71db3ba06032572846997a3741444e3f1d9222e70c04989f6cbb786960862f8 | e130f4f1f7dba28beff9afd30dfab428b5adb9b34ffa4de1e34fe1949def7d04 |
| `other` | acf7dd63e66b21dc7be15a1e649443f1b35229363edcf1d442f900b97d76e095 | fc201c841a9c43e8b2dff7449e88ef20913c150038d94c670d73b6125e366960 |

## Records

### `erasure-record`

- signers: `issuer`, `other`
- seeds: none

### `disclosure-record`

- signers: `issuer`, `recipient`, `other`
- seeds: none

### `dispute-opening`

- signers: `issuer`, `payee`, `recipient`, `other`
- seeds: none

### `recipient-retention`

- signers: `issuer`, `recipient`, `other`
- seeds: none

### `manifest`

- signers: `manifest`, `other`
- seeds: none

### `decision-record`

- signers: `decider`, `other`
- seeds: none

### `rail-extract`

- signers: `rail`, `other`
- seeds: none

### `effect-extract`

- signers: `effect`, `other`
- seeds: none

### `inclusion`

- signers: `issuer`, `witness`, `other`
- seeds: none

### `countersign`

- signers: `issuer`, `payee`, `other`
- seeds: none

### `blinded-holder`

- signers: `issuer`, `holder`, `other`
- seeds: none

### `dispute`

- signers: `issuer`, `payee`, `recipient`, `other`
- seeds: none

### `sealed`

- signers: `issuer`, `recipient`, `holder`
- seeds: `cedulon-pq-v2 kem recipient seed`, `cedulon-pq-v2 kem ephemeral seed`
- sealed-go: go1.27.0
- The twelve files are sealed under the ChaCha8 stream
  `testing/cryptotest.SetGlobalRandom` installs for
  `binary.BigEndian.Uint64` of the first eight octets of SHA-256 of
  `cedulon-pq-v2 kem ephemeral seed`. The generator reads that stream
  itself, because the DRBG testing hook is reachable only from
  `testing/cryptotest`. On go1.27.0 the bytes match `crypto/hpke`
  `NewSender` under `SetGlobalRandom` with that seed, and two
  generations write the same twelve files. The pq job compares those
  files byte for byte when its `go version` is go1.27.0, and by
  verdict otherwise.

### `checkpoint-slh`

- signers: `issuer` (the hybrid checkpoint), `other` (the classic octets
  `neg-pair-digest.json` is bound to), and the SLH-DSA keys `issuer-slh-sha2`,
  `issuer-slh-shake`, and `other-slh-sha2`
- seeds: none
- writer: the second command above, after the `node-positive.json` files
- reproducibility: verified, not regenerated. SLH-DSA signing in Node is
  hedged, as ML-DSA-87 signing is, so the command writes only a file that
  is absent, as it writes `node-positive.json`, and a second run does not
  reproduce the bytes. `SHA256SUMS` pins the committed files; a regenerated
  tree is compared with them by verdict.
- SLH-DSA signature: the standard-library runner checks every step of
  these files but the SLH-DSA verification, and exits 3 on
  `positive-sha2.json`, `positive-shake.json`, `neg-signature-sha2.json`,
  and `neg-signature-shake.json`. `tools/pq-interop-slh`, a separate Go
  module that pins and vendors `github.com/cloudflare/circl` v1.6.5, is the
  same runner with that verification (`sign/slhdsa`, pure SLH-DSA, the
  empty context string, over the ToBeSigned octets) and decides those four
  as well. From the repository root it builds offline with
  `GOTOOLCHAIN=local GOPROXY=off go build -C tools/pq-interop-slh -o ../../build/pq-interop-slh .`
  and takes the runner's arguments:
  `build/pq-interop-slh verify -record checkpoint-slh -receipt interop/pq/v2/checkpoint-slh/positive-sha2.json -pins interop/pq/v2/pins`.

## SLH-DSA keys

Each SLH-DSA key is derived from three labels, each hashed with SHA-256.
The 96 octets SK.seed, SK.prf, and PK.seed, in that order, are the seed of
`openssl genpkey -algorithm SLH-DSA-SHA2-256s -pkeyopt hexseed:<hex>`
(`SLH-DSA-SHAKE-256s` for `slh-dsa-shake-256s`). The keys are the result
of that derivation with OpenSSL 3.5.9, and the OpenSSL 3.5.8 command line
derives the same three keys. Node cannot compute PK.root, the public root
of key generation, from the seeds, so the writer holds
PK.root (the last 32 octets of the SPKI) and builds the PKCS#8 from the
three seeds and PK.root. The SPKI DER SHA-256 below and an SLH-DSA
signature that verifies under the pinned SPKI check the derivation.

| Key | Signer | Parameter set | Labels | SPKI DER SHA-256 |
| --- | --- | --- | --- | --- |
| `issuer-slh-sha2` | `issuer` | `slh-dsa-sha2-256s` | `cedulon-pq-v2 issuer slh-dsa-sha2-256s sk.seed`, `cedulon-pq-v2 issuer slh-dsa-sha2-256s sk.prf`, `cedulon-pq-v2 issuer slh-dsa-sha2-256s pk.seed` | e994472c37ded329b44b7b3d92dfbfbaaf61d2bb81ad208d8772a22f4fd34c20 |
| `issuer-slh-shake` | `issuer` | `slh-dsa-shake-256s` | `cedulon-pq-v2 issuer slh-dsa-shake-256s sk.seed`, `cedulon-pq-v2 issuer slh-dsa-shake-256s sk.prf`, `cedulon-pq-v2 issuer slh-dsa-shake-256s pk.seed` | bed9117cd9e2ee3a2ac2aa33469760b04cc031691820829fa74d7662cff1c490 |
| `other-slh-sha2` | `other` | `slh-dsa-sha2-256s` | `cedulon-pq-v2 other slh-dsa-sha2-256s sk.seed`, `cedulon-pq-v2 other slh-dsa-sha2-256s sk.prf`, `cedulon-pq-v2 other slh-dsa-sha2-256s pk.seed` | 2505be3bf1424257ab2bab0e82f98a4333f95099c042fbb666fbc32ab8a9f898 |

`pins/<key>.json` holds `slhDsaSpkiPem` and `akpCoseKeyHex`: the AKP
COSE_Key (kty 7, `alg` -65537 or -65538, and `pub`), whose 64-octet `pub`
is the SPKI's last 64 octets.
