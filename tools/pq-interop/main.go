// Command pq-interop is the standard-library Go runner of the Cedulon PQ
// interop vectors. Its code is the runner package, which the SLH-DSA module
// (tools/pq-interop-slh) builds with its SLH-DSA verification; this command
// passes none, so `verify -record checkpoint-slh` leaves that step unchecked.
package main

import (
	"os"

	"cedulon.local/pq-interop/runner"
)

func main() {
	os.Exit(runner.Main(os.Args[1:], nil))
}
