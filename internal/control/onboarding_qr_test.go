package control

import (
	"context"
	"encoding/base64"
	"image/png"
	"os/exec"
	"strings"
	"testing"
)

func TestOnboardingQR(t *testing.T) {
	if _, e := exec.LookPath("qrencode"); e != nil {
		t.Skip("install qrencode for QR integration test")
	}
	qr, e := qrImage(context.Background(), "https://vpn.example.test/connect?network=office")
	if e != nil {
		t.Fatal(e)
	}
	raw, ok := strings.CutPrefix(string(qr), "data:image/png;base64,")
	if !ok {
		t.Fatal("invalid data URI")
	}
	im, e := png.Decode(base64.NewDecoder(base64.StdEncoding, strings.NewReader(raw)))
	if e != nil || im.Bounds().Dx() < 100 {
		t.Fatal("invalid QR PNG", e)
	}
}
