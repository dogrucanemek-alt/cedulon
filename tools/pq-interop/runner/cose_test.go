package runner

import "testing"

func TestCheckCritEmpty(t *testing.T) {
	kid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	empty := protectedHeaderCrit(algEd25519, kid, ctyReceipt, nil, []int64{}, true, nil)
	decoded, err := decodeCbor(empty)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCrit(decoded); err == nil || err.Error() != "cose-protected-header" {
		t.Fatalf("empty crit: got %v", err)
	}

	absent := protectedHeaderCrit(algEd25519, kid, ctyReceipt, nil, nil, false, nil)
	decoded, err = decodeCbor(absent)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCrit(decoded); err != nil {
		t.Fatalf("absent crit: %v", err)
	}

	one := protectedHeaderCrit(algEd25519, kid, ctyReceipt, nil, []int64{3}, true, nil)
	decoded, err = decodeCbor(one)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCrit(decoded); err != nil {
		t.Fatalf("crit [3]: %v", err)
	}
}
