package agent

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Exact DNS wire encoding: "tunnelbun-health" is 16 bytes, not 15.
// A malformed label makes the resolver discard the probe on both IP families.
func TestDNSHealthQueryWireFormat(t *testing.T) {
	want, err := hex.DecodeString("4d47010000010000000000001074756e6e656c62756e2d6865616c746807696e76616c69640000010001")
	if err != nil {
		t.Fatal(err)
	}
	if got := dnsHealthQuery(); !bytes.Equal(got, want) {
		t.Fatalf("invalid DNS probe: got %x, want %x", got, want)
	}
}
