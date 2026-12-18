package control

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestWireGuardFileName(t *testing.T) {
	r := regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)
	a := wireguardFilename("android-phone-very-long", "id1")
	b := wireguardFilename("android-phone-very-long", "id2")
	if !r.MatchString(a) || a == b {
		t.Fatal(a, b)
	}
}

func TestZDRRejectsDNSPayload(t *testing.T) {
	s := Server{settings: Settings{ZeroDataRetention: true}}
	r := httptest.NewRequest("POST", "/api/v1/nodes/test/dns-report", strings.NewReader("not even JSON"))
	r.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 43))
	w := httptest.NewRecorder()
	s.dnsReportAPI(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
