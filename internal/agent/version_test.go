package agent

import (
	"testing"
	"tunnelbun/internal/buildinfo"
)

func TestInfrastructureControllerVersion(t *testing.T) {
	if err := checkControllerVersion(buildinfo.String()); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "0.14.0-dev", "0.15.0-dev (other)"} {
		if checkControllerVersion(v) == nil {
			t.Fatalf("accepted incompatible version %q", v)
		}
	}
}
