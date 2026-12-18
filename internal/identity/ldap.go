package identity

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"tunnelbun/internal/core"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type LDAPConfig struct{ URL, BindDN, Password, BaseDN, Filter, UsernameAttribute string }
type LDAPEntry struct {
	DN, Username, Name, Email string
	MemberOf                  []string
}

var ldapAttr = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,63}$`)

// SearchLDAP is optional: OpenLDAP's ldapsearch performs TLS certificate validation
// and BER decoding. No shell, no password in argv, no persistent bind secret.
func SearchLDAP(ctx context.Context, c LDAPConfig) ([]LDAPEntry, error) {
	u, e := url.Parse(c.URL)
	if e != nil || u.Scheme != "ldaps" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(c.URL, " \t\r\n") || c.BaseDN == "" || len(c.BaseDN) > 2048 || c.BindDN == "" || c.Password == "" || len(c.Password) > 4096 {
		return nil, ErrInvalid
	}
	if c.UsernameAttribute == "" {
		c.UsernameAttribute = "uid"
	}
	if !ldapAttr.MatchString(c.UsernameAttribute) {
		return nil, ErrInvalid
	}
	if c.Filter == "" {
		c.Filter = "(objectClass=inetOrgPerson)"
	}
	if !strings.HasPrefix(c.Filter, "(") || !strings.HasSuffix(c.Filter, ")") || len(c.Filter) > 2048 {
		return nil, ErrInvalid
	}
	executable, e := exec.LookPath("ldapsearch")
	if e != nil {
		return nil, errors.New("LDAP import requires ldap-utils (ldapsearch)")
	}
	f, e := os.CreateTemp("", "tunnelbun-ldap-")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	defer os.Remove(f.Name())
	if _, e = f.WriteString(c.Password); e != nil {
		f.Close()
		return nil, e
	}
	// Keep a private, unlinked regular file open for ldapsearch; it can
	// read the password via an inherited descriptor without a named secret.
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return nil, e
	}
	if e = os.Remove(f.Name()); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-LLL", "-x", "-H", c.URL, "-D", c.BindDN, "-y", "/proc/self/fd/3", "-b", c.BaseDN, "-s", "sub", "-o", "ldif-wrap=no", "-o", "nettimeout=5", "-l", "10", "-z", "2000", c.Filter, c.UsernameAttribute, "cn", "mail", "memberOf") // system CA trust; never disable verification
	cmd.ExtraFiles = []*os.File{f}
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "LDAP") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "LDAPTLS_REQCERT=demand", "LDAPTLS_REQSAN=demand", "LDAPCONF=/dev/null", "LDAPRC=tunnelbun-no-ldaprc", "LDAPREFERRALS=off", "LDAPTLS_CACERT=/etc/ssl/certs/ca-certificates.crt")
	var out limitedBuffer
	out.limit = 4 << 20
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil {
		return nil, errors.New("LDAP search failed (check TLS trust, credentials, base, filter and result limit)")
	}
	return parseLDIF(out.Bytes(), c.UsernameAttribute)
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		return 0, errors.New("LDAP result too large")
	}
	return b.buf.Write(p)
}
func (b *limitedBuffer) Bytes() []byte { return b.buf.Bytes() }
func parseLDIF(raw []byte, username string) ([]LDAPEntry, error) {
	var records []LDAPEntry
	attrs := map[string][]string{}
	flush := func() error {
		if len(attrs) == 0 {
			return nil
		}
		first := func(k string) string {
			if len(attrs[k]) > 0 {
				return attrs[k][0]
			}
			return ""
		}
		dn := first("dn")
		un := first(strings.ToLower(username))
		if dn == "" {
			return ErrInvalid
		}
		if un != "" {
			records = append(records, LDAPEntry{dn, normalize(un), first("cn"), first("mail"), append([]string(nil), attrs["memberof"]...)})
		}
		attrs = map[string][]string{}
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 4096), 1<<20)
	var line string
	consume := func(l string) error {
		if l == "" {
			return flush()
		}
		if strings.HasPrefix(l, "#") {
			return nil
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return ErrInvalid
		}
		if strings.HasPrefix(v, "<") {
			return ErrInvalid
		}
		if strings.HasPrefix(v, ":") {
			b, e := base64.StdEncoding.DecodeString(strings.TrimSpace(v[1:]))
			if e != nil {
				return e
			}
			v = string(b)
		} else {
			v = strings.TrimPrefix(v, " ")
		}
		attrs[strings.ToLower(k)] = append(attrs[strings.ToLower(k)], v)
		return nil
	}
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, " ") {
			if line == "" {
				return nil, ErrInvalid
			}
			line += l[1:]
			continue
		}
		if e := consume(line); e != nil {
			return nil, e
		}
		line = l
	}
	if e := sc.Err(); e != nil {
		return nil, e
	}
	if e := consume(line); e != nil {
		return nil, e
	}
	if e := flush(); e != nil {
		return nil, e
	}
	return records, nil
}

// Import is an explicit, additive user import. Existing local accounts are never
// overwritten; imported LDAP memberships are refreshed, local memberships retained.
func (s *Store) ImportLDAP(actor, source string, entries []LDAPEntry) (int, error) {
	if len(entries) == 0 || len(entries) > 2000 {
		return 0, ErrInvalid
	}
	n := 0
	err := s.change(actor, "ldap.import", fmt.Sprintf("%d entries", len(entries)), func(d *data) error {
		seen := map[string]bool{}
		for _, entry := range entries {
			if !core.ValidName(entry.Username) || len(entry.Name) > 256 || len(entry.Email) > 320 || entry.DN == "" || len(entry.MemberOf) > 200 || seen[entry.Username] {
				return ErrInvalid
			}
			seen[entry.Username] = true
			origin := "ldap:" + core.Hash(source+"\x00"+entry.DN)
			u, ok := d.Users[entry.Username]
			if ok && u.Source != origin {
				return fmt.Errorf("%w: username collision %s", ErrConflict, entry.Username)
			}
			if !ok {
				id, e := core.Secret()
				if e != nil {
					return e
				}
				u = User{ID: id, Username: entry.Username, Source: origin, Version: 0}
			}
			g := []string{}
			for _, v := range u.Groups {
				if !strings.HasPrefix(v, "ldap-") {
					g = append(g, v)
				}
			}
			for _, dn := range entry.MemberOf {
				if dn == "" || len(dn) > 2048 {
					return ErrInvalid
				}
				name := "ldap-" + core.Hash(source + "\x00" + dn)[:32]
				d.Groups[name] = Group{name, dn}
				if !contains(g, name) {
					g = append(g, name)
				}
			}
			u.Name = entry.Name
			u.Email = entry.Email
			u.Groups = g
			u.Version++
			d.Users[u.Username] = u
			n++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
