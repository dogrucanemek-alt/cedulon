# OpenTimestamps fixtures

Fetched once, then verified offline. Nothing in `tests/time-anchor.test.ts` contacts a network.

| File | Source | SHA-256 of the file bytes |
| --- | --- | --- |
| `hello-world.txt` | https://raw.githubusercontent.com/opentimestamps/opentimestamps-client/master/examples/hello-world.txt | `03ba204e50d126e4674c005e04d82e84c21366780af1f43bd54a37816b6ab340` |
| `hello-world.txt.ots` | https://raw.githubusercontent.com/opentimestamps/opentimestamps-client/master/examples/hello-world.txt.ots | `be61ecb940db2e4a6f89fbed59c8d4f7f74fa756cbc1fad1ad7aabcb2bf59c30` |
| `block-358391.header.hex` | https://blockstream.info/api/block/000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319/header (the same 80 header bytes from https://mempool.space/api/block/000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319/header) | `8555f84a925c3fc4ae1a60c736f4057e1f00dee0c7620bc665b2b47d1acd5be0` |

`hello-world.txt` is the 13 bytes `Hello World!\n`. Its SHA-256 is the file digest stored in the `.ots` proof. The proof's Bitcoin attestation is block **358391**. The 80-byte header is the hex in `block-358391.header.hex` (one trailing newline in the file; the header itself is the 160 hex characters). The display block hash is `000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319`. Header time is `1432827678` (2015-05-28T15:41:18Z).

The `.ots` file is binary. It contains `0x00` and `0x0D` as proof bytes, not as line endings.
