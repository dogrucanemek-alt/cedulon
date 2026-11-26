# camt.053 → Rail Extract

Offline reader for a Bank-to-Customer statement a bank already produces
(`BkToCstmrStmt`, namespace
`urn:iso:std:iso:20022:tech:xsd:camt.053.001.08`). Any other namespace is
refused as `unsupported-version`. It emits a Cedulon Rail Extract body as
RFC 8785 JSON. It does not ask the bank to run Cedulon. Publishing a
package is out of scope; this sits in `interop/` for the same reason
`mizan-ig` does.

The field table and the refusal rules are `REFERENCE_RULES` and
`CONVERTER_RULES` in `convert.ts`. The tests lock every `CONVERTER_RULES`
sentence in full. `REFERENCE_RULES` is locked on channel, field, path, and
the source phrases the reference test names.
Short form:

| Channel | Reference written into `x402PaymentRef` / extract `ref` |
|---|---|
| SEPA Credit Transfer | `Ntry/NtryDtls/TxDtls/Refs/EndToEndId` (`NOTPROVIDED` is not a reference) |
| Card | `Ntry/NtryDtls/TxDtls/CardTx/Tx/Indv/TxId/TxRef` |
| x402 (Base profile of core-05) | `txHash:logIndex` — not an element of camt.053 |

`railId` is the constant `camt.053`. Amounts are minor units. A `DBIT` row
is a settlement. A `CRDT` row is listed on `credits` and is not a
settlement, so incoming money cannot close a spend receipt. The ISO code
is kept as `cdtDbtInd` on either list; the audit matches settlements on
`ref`, amount and currency and does not read `cdtDbtInd`. An entry with no
`TxDtls`, or whose transaction amounts do not sum to the entry, is refused.
A `StmtPgntn` that is not page 1 of a finished statement is
`partial-statement`. A row whose time falls outside `FrToDt` is kept.
`extract-scope-mismatch` is named when that body is presented as a rail
extract, whether or not a rail key is pinned. Rows presented alone have no
declared window: the unsigned audit does not name `extract-scope-mismatch`,
and its summary is `audit: balanced`.

The five files in `fixtures/` are synthetic. The IBAN
`DE89370400440532013000` is the published example, not a customer account.
An unsigned statement audits as `conditional`. A test key changes that only
when the verifier pins the key. A row outside the window, once the body is
an extract, stays conditional even with the pin, because
`extract-scope-mismatch` doubts the extract. The same rows presented
unsigned stay `audit: balanced`.

```ts
import { camt053ToCanonical } from "./convert.ts";
```
