# camt.053 → Rail Extract

Offline reader for a Bank-to-Customer statement a bank already produces
(`BkToCstmrStmt`). It emits a Cedulon Rail Extract body as RFC 8785 JSON.
It does not ask the bank to run Cedulon. Publishing a package is out of scope;
this sits in `interop/` for the same reason `mizan-ig` does.

The field table and the refusal rules are `REFERENCE_RULES` and
`CONVERTER_RULES` in `convert.ts`. Those constants are what the tests lock.
Short form:

| Channel | Reference written into `x402PaymentRef` / extract `ref` |
|---|---|
| SEPA Credit Transfer | `Ntry/NtryDtls/TxDtls/Refs/EndToEndId` (`NOTPROVIDED` is not a reference) |
| Card | `Ntry/NtryDtls/TxDtls/CardTx/Tx/Indv/TxId/TxRef` |
| x402 (Base profile of core-05) | `txHash:logIndex` — not an element of camt.053 |

`railId` is the constant `camt.053`. Amounts are minor units. `CRDT` and
`DBIT` are both rows; the ISO code is kept as `cdtDbtInd`. An entry with no
`TxDtls`, or whose transaction amounts do not sum to the entry, is refused.
A row whose time falls outside `FrToDt` is kept, and the audit names
`extract-scope-mismatch`.

The five files in `fixtures/` are synthetic. The IBAN
`DE89370400440532013000` is the published example, not a customer account.
An unsigned statement audits as `conditional`. A test key changes that only
when the verifier pins the key. A row outside the window stays conditional
even then, because `extract-scope-mismatch` doubts the extract.

```ts
import { camt053ToCanonical } from "./convert.ts";
```
