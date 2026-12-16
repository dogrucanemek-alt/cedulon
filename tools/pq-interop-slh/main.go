// Command pq-interop-slh is the pq-interop runner (tools/pq-interop) with
// the SLH-DSA verification of `verify -record checkpoint-slh`, step S9 of
// the SLH-DSA checkpoint design note, which the standard library cannot do.
// The check is github.com/cloudflare/circl's sign/slhdsa, pinned and
// vendored: pure SLH-DSA with the empty context string over the object's
// ToBeSigned octets, for SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s. Every
// other step and subcommand is the runner's own code.
package main

import (
	"os"

	"cedulon.local/pq-interop/runner"
	"github.com/cloudflare/circl/sign/slhdsa"
)

func main() {
	os.Exit(runner.Main(os.Args[1:], verifySlh))
}

// slhParameterSets are the CIRCL parameter sets of the two kinds the runner
// passes.
var slhParameterSets = map[string]slhdsa.ID{
	"slh-dsa-sha2-256s":  slhdsa.SHA2_256s,
	"slh-dsa-shake-256s": slhdsa.SHAKE_256s,
}

// verifySlh is the runner's SlhVerifier: slhdsa.Verify of signature over
// message, wrapped as a pure message (not HashSLH-DSA's pre-hash), with the
// empty context string, under public as a key of kind's parameter set. A
// kind outside the two, or a public key that is not that set's 64 octets,
// does not verify.
func verifySlh(kind string, public, message, signature []byte) bool {
	id, ok := slhParameterSets[kind]
	if !ok {
		return false
	}
	key := slhdsa.PublicKey{ID: id}
	if err := key.UnmarshalBinary(public); err != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(message), signature, nil)
}
