# PQ interop with SLH-DSA

The `tools/pq-interop` runner with the SLH-DSA verification of
`verify -record checkpoint-slh` (step S9 of the SLH-DSA checkpoint design
note), which the Go standard library cannot do. It is a separate module so
that `tools/pq-interop` keeps the standard library only.

- `github.com/cloudflare/circl` v1.6.5, pinned in `go.mod` and `go.sum` and
  vendored with its LICENSE (`go work vendor`: only the packages the module
  imports, and theirs, which include `golang.org/x/crypto` and
  `golang.org/x/sys`).
- `go.work` names this module and `../pq-interop`, so the runner package is
  built from its source in this repository, not from a copy.
- S9 is `slhdsa.Verify`: pure SLH-DSA (not HashSLH-DSA) with the empty
  context string over the object's ToBeSigned octets, under the pinned key,
  for SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s. Every other step and
  subcommand is the runner's.

From the repository root, without a module download:

```text
GOTOOLCHAIN=local GOPROXY=off go build -C tools/pq-interop-slh -o ../../build/pq-interop-slh .
build/pq-interop-slh verify -record checkpoint-slh -receipt interop/pq/v2/checkpoint-slh/positive-sha2.json -pins interop/pq/v2/pins
```

To move to another CIRCL release, change the version in `go.mod`, then run
`go mod tidy` with `GOWORK=off` and `go work vendor`, with the Go checksum
database on.
