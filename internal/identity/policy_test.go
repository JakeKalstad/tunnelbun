package identity

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestMandatoryMFAPolicy(t *testing.T) {
	s, p := setup(t)
	if err := s.AddUser("admin", "alice", "Alice", "", "alice-password-123"); err != nil {
		t.Fatal(err)
	}
	codes, hashes, err := recoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.change("admin", "test.enroll", "admin", func(d *data) error {
		u := d.Users["admin"]
		u.MFASecret = mfaEncoding.EncodeToString([]byte("12345678901234567890"))
		u.RecoveryHashes = hashes
		u.Version++
		d.Users[u.Username] = u
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	alice, _ := s.User("alice")
	old := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	if !p.StartSession(old, r, alice) {
		t.Fatal("initial session")
	}
	admin, _ := s.User("admin")
	if err = s.setMFAPolicy(admin, codes[0], true); err != nil {
		t.Fatal(err)
	}
	r.AddCookie(old.Result().Cookies()[0])
	if _, _, ok := p.Auth(r); ok {
		t.Fatal("old session survived")
	}
	if err = s.setMFAPolicy(admin, codes[1], false); err == nil {
		t.Fatal("stale policy mutation")
	}
	m := http.NewServeMux()
	p.RenderAccountSecurity = func(http.ResponseWriter, SecurityView, int) { t.Fatal("restricted session received workspace layout") }
	p.Register(m)
	w := req(m, "GET", "/login", nil, nil, "")
	csrf := field(t, w.Body.String(), "csrf")
	w = req(m, "POST", "/login", url.Values{"csrf": {csrf}, "username": {"alice"}, "password": {"alice-password-123"}}, w.Result().Cookies()[0], "")
	if w.Code != 303 || w.Header().Get("Location") != "/account/security" {
		t.Fatal(w.Code, w.Header())
	}
	var c *http.Cookie
	for _, v := range w.Result().Cookies() {
		if v.Name == "tunnelbun_session" {
			c = v
		}
	}
	if c == nil {
		t.Fatal("missing enrollment cookie")
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	if _, _, ok := p.Auth(r); ok {
		t.Fatal("enrollment session authorized")
	}
	if _, _, ok := p.securityAuth(r); !ok {
		t.Fatal("enrollment inaccessible")
	}
	w = req(m, "GET", "/account/security", nil, c, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "required by your administrator") {
		t.Fatal(w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "class=\"sidebar\"") || !strings.Contains(w.Body.String(), "value=\"sign-out\"") {
		t.Fatal("restricted enrollment layout incorrect")
	}
	csrf = field(t, w.Body.String(), "csrf")
	w = req(m, "POST", "/account/security", url.Values{"csrf": {csrf}, "password": {"alice-password-123"}, "action": {"policy-off"}, "factor": {"000000"}}, c, "")
	if w.Code != 403 {
		t.Fatal("restricted policy change", w.Code)
	}
	if err = s.ResetAdminMFA("admin"); err != nil {
		t.Fatal(err)
	}
	if !s.MFARequired() {
		t.Fatal("recovery bypassed policy")
	}
	reopened, err := Open(s.path, "", "")
	if err != nil || !reopened.MFARequired() {
		t.Fatal("policy not durable", err)
	}
}

func TestCloneDataIsolation(t *testing.T) {
	original := data{Users: map[string]User{"a": {Groups: []string{"g"}, RecoveryHashes: []string{"h"}}}, Key: []byte{1}, RetiredKeys: []retiredSigningKey{{Public: []byte{2}}}, Audit: []Event{{Actor: "a"}}}
	candidate := cloneData(original)
	u := candidate.Users["a"]
	u.Groups[0] = "other"
	u.RecoveryHashes[0] = "other"
	candidate.Key[0] = 9
	candidate.RetiredKeys[0].Public[0] = 9
	candidate.Audit[0].Actor = "other"
	delete(candidate.Users, "a")
	if original.Users["a"].Groups[0] != "g" || original.Users["a"].RecoveryHashes[0] != "h" || original.Key[0] != 1 || original.RetiredKeys[0].Public[0] != 2 || original.Audit[0].Actor != "a" {
		t.Fatal("candidate aliases live data")
	}
}

func BenchmarkIdentitySnapshotCopy(b *testing.B) {
	src := data{Users: map[string]User{}, Audit: make([]Event, 1000)}
	for i := 0; i < 100; i++ {
		name := fmt.Sprint(i)
		src.Users[name] = User{Username: name, Groups: []string{"g"}, RecoveryHashes: []string{strings.Repeat("a", 64)}}
	}
	b.Run("JSON", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			raw, _ := json.Marshal(src)
			var dst data
			if e := json.Unmarshal(raw, &dst); e != nil {
				b.Fatal(e)
			}
		}
	})
	b.Run("Clone", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = cloneData(src)
		}
	})
}
