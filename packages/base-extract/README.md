# `@cedulon/base-extract`

Read-only: Base Sepolia USDC `Transfer` logs as a Cedulon `RailExtract`.
No wallet, no key, no transaction.

```ts
import { fetchUsdcExtract, makeRpc } from "@cedulon/base-extract";

const extract = await fetchUsdcExtract({
  rpc: makeRpc(process.env.CEDULON_RPC_URL!),
  account: "0x...",
  fromBlock: 31_000_000,
  toBlock: 31_001_000,
});
```

The package is marked `private` and is not published. This repository
builds it to `dist` so a packed install works outside the workspace.

## Optional `authorizer` and `authorizationNonce`

For a contract in the package address map (Base Sepolia USDC and Base
USDC), a settlement record MAY carry both `authorizer` (`0x` plus 40
lowercase hex digits) and `authorizationNonce` (`0x` plus 64 lowercase
hex digits). The two members are written together, and only when the
transaction receipt holds an `AuthorizationUsed` log at `logIndex - 1`
of the `Transfer`, in the same transaction, from the same contract
address as the `Transfer`, with `authorizer` equal to the `Transfer`
`from`. They are left out when that previous log is absent, is another
event, fails one of those conditions, or when the `Transfer` itself is
not the three-topic, 32-octet form the pairing reads. A `Transfer` that
is the first log of its receipt has no previous log in that receipt, so
the members are left out.

`fetchUsdcExtract` asks `eth_getTransactionReceipt` once per distinct
transaction that holds at least one kept `Transfer` from the configured
address. Callers of the known contracts now receive an error, where they
previously received an extract, when the node does not answer
`eth_getTransactionReceipt` for such a transaction, leaves the block hash
out of such a `Transfer`, its receipt or its block, or gives two conflicting
copies of one log. They also receive one when the configured address is one
of the map only after digits are cut or added. A contract that is not in
the address map and is fetched with a caller-given `railId` keeps the
previous path and does not request receipts.

The two members identify an authorization only together with the chain
and the contract. The record does not carry the chain or the contract.
The address map states which contracts are treated as Circle's FiatToken.
It does not prove which implementation a proxy used at that block. A
receipt whose first logs were left out by the node cannot always be told
from a complete one. A later reorganisation is not followed.

`logsToExtract` writes the same two members when the caller passes
`receipts`. It then reads `blocks` by number, and two entries for one number
that differ in time or hash are an error. With `receipts` left out, the
extract and every error already named by that function stay as they were.

Repository: https://github.com/dogrucanemek-alt/cedulon
