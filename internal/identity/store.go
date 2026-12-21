// Package identity implements Tunnelbun's single-instance identity registry.
package identity

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"tunnelbun/internal/core"
)

const AdminGroup = "tunnelbun-admins"
const rounds = 600000

var ErrInvalid = errors.New("invalid identity operation")
var ErrConflict = errors.New("identity conflict or last administrator")

type User struct {
	ID, Username, Name, Email, PasswordHash, Source string
	Groups                                          []string
	Disabled                                        bool
	Version                                         uint64
	MFASecret                                       string   `json:",omitempty"`
	MFALast                                         int64    `json:",omitempty"`
	RecoveryHashes                                  []string `json:",omitempty"`
}
type Group struct{ Name, Description string }
type Client struct {
	ID, Name, RedirectURI, SecretHash string
	Public                            bool
	Version                           uint64
}
type Event struct {
	At                    time.Time
	Actor, Action, Target string
	Sequence              uint64 `json:",omitempty"`
}

// State is the durable identity model. It contains private signing material
// and credentials; never expose it through HTTP or MCP.
type State struct {
	MFARequired bool `json:",omitempty"`
	Users       map[string]User
	Groups      map[string]Group
	Clients     map[string]Client
	Key         []byte
	RetiredKeys []RetiredSigningKey `json:",omitempty"`
	Audit       []Event
	Invitations map[string]Invitation
}
type data = State

type UserView struct {
	User
	HasPassword bool
}
type Snapshot struct {
	Users   []UserView
	Groups  []Group
	Clients []Client
	Audit   []Event
}
type Store struct {
	mu         sync.RWMutex
	path       string
	repository core.StateRepository[State]
	d          data
	key        *rsa.PrivateKey
}

// PBKDF2-HMAC-SHA256 (RFC 8018), one 32-byte block. Versioned record format.
func derive(password string, salt []byte, iterations int) []byte {
	m := hmac.New(sha256.New, []byte(password))
	m.Write(salt)
	var block [4]byte
	binary.BigEndian.PutUint32(block[:], 1)
	m.Write(block[:])
	u := m.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iterations; i++ {
		m.Reset()
		m.Write(u)
		u = m.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}
func passwordHash(password string) (string, error) {
	if len(password) < 12 || len(password) > 1024 {
		return "", ErrInvalid
	}
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return "", e
	}
	return "pbkdf2-sha256$600000$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(derive(password, salt, rounds)), nil
}
func verifyPassword(hash, password string) bool {
	p := strings.Split(hash, "$")
	salt := make([]byte, 16)
	want := make([]byte, 32)
	valid := false
	if len(p) == 4 && p[0] == "pbkdf2-sha256" && p[1] == "600000" {
		a, e := base64.RawStdEncoding.DecodeString(p[2])
		b, f := base64.RawStdEncoding.DecodeString(p[3])
		if e == nil && f == nil && len(a) == 16 && len(b) == 32 {
			salt = a
			want = b
			valid = true
		}
	}
	if len(password) > 1024 {
		password = ""
		valid = false
	}
	got := derive(password, salt, rounds)
	return subtle.ConstantTimeCompare(want, got) == 1 && valid
}
func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func (u User) Admin() bool    { return !u.Disabled && contains(u.Groups, AdminGroup) }
func (u User) CanLogin() bool { return !u.Disabled && u.PasswordHash != "" }
func Open(path, username, passwordFile string) (*Store, error) {
	return OpenRegistry(path, username, passwordFile, core.FileRegistry(path))
}

func OpenRegistry(path, username, passwordFile string, registry core.Registry) (*Store, error) {
	return OpenRepository(path, username, passwordFile, core.AdaptRegistry[State](registry))
}

// OpenRepository accepts a typed backend without encoding identity state.
func OpenRepository(path, username, passwordFile string, repository core.StateRepository[State]) (*Store, error) {
	if repository == nil {
		return nil, errors.New("identity repository required")
	}
	s := &Store{path: path, repository: repository}
	var e error
	s.d, e = repository.Load()
	if e == nil {
		if s.d.Users == nil || s.d.Groups == nil || s.d.Clients == nil || !hasAdmin(s.d) {
			return nil, errors.New("invalid identity state: no usable administrator or missing registry")
		}
		s.key, e = x509.ParsePKCS1PrivateKey(s.d.Key)
		if e != nil {
			return nil, e
		}
		if s.key.N.BitLen() < 2048 || validateRetiredKeys(s.d.RetiredKeys, s.key) != nil {
			return nil, ErrInvalid
		}
		return s, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if passwordFile == "" {
		return nil, errors.New("first start requires BOOTSTRAP_PASSWORD_FILE")
	}
	username = normalize(username)
	if !core.ValidName(username) {
		return nil, ErrInvalid
	}
	info, e := os.Stat(passwordFile)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1026 {
		return nil, errors.New("bootstrap password file must be private, regular and <=1026 bytes")
	}
	p, e := os.ReadFile(passwordFile)
	if e != nil {
		return nil, e
	}
	hash, e := passwordHash(strings.TrimRight(string(p), "\r\n"))
	if e != nil {
		return nil, e
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		return nil, e
	}
	id, e := core.Secret()
	if e != nil {
		return nil, e
	}
	s.key = key
	s.d = data{Users: map[string]User{username: {ID: id, Username: username, Name: username, PasswordHash: hash, Source: "local", Groups: []string{AdminGroup}, Version: 1}}, Groups: map[string]Group{AdminGroup: {Name: AdminGroup, Description: "Tunnelbun control plane administrators"}}, Clients: map[string]Client{}, Key: x509.MarshalPKCS1PrivateKey(key)}
	if e = s.repository.Initialize(s.d); e != nil {
		return nil, e
	}
	return s, nil
}
func hasAdmin(d data) bool {
	for _, u := range d.Users {
		if u.Admin() && u.CanLogin() {
			return true
		}
	}
	return false
}
func (s *Store) change(actor, action, target string, fn func(*data) error) error {
	return s.changeAuthorized(actor, action, target, true, fn)
}
func (s *Store) changeAuthorized(actor, action, target string, admin bool, fn func(*data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.d.Users[actor]; !ok || (admin && !u.Admin()) || !u.CanLogin() {
		return ErrInvalid
	}
	d := cloneData(s.d)
	var e error
	if e = fn(&d); e != nil {
		return e
	}
	if !hasAdmin(d) {
		return ErrConflict
	}
	for k, v := range d.Invitations {
		if v.Pending() {
			u, ok := d.Users[v.Issuer]
			if !ok || !u.Admin() || !u.CanLogin() {
				v.Revoked = true
				d.Invitations[k] = v
			}
		}
	}
	var sequence uint64
	if len(d.Audit) > 0 {
		sequence = d.Audit[len(d.Audit)-1].Sequence
		if sequence == 0 {
			for i := range d.Audit {
				d.Audit[i].Sequence = uint64(i + 1)
			}
			sequence = uint64(len(d.Audit))
		}
	}
	d.Audit = append(d.Audit, Event{time.Now().UTC(), actor, action, target, sequence + 1})
	nextKey := s.key
	if !bytes.Equal(d.Key, s.d.Key) {
		nextKey, e = x509.ParsePKCS1PrivateKey(d.Key)
		if e != nil {
			return e
		}
		if e = validateRetiredKeys(d.RetiredKeys, nextKey); e != nil {
			return e
		}
	}
	if e = s.repository.Commit(s.d, d); e != nil {
		return e
	}
	if _, staging := s.repository.(stagedRepository); !staging && len(d.Audit) > 1000 {
		d.Audit = append([]Event(nil), d.Audit[len(d.Audit)-1000:]...)
	}
	s.d = d
	s.key = nextKey
	return nil
}
func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := Snapshot{Audit: append([]Event(nil), s.d.Audit...)}
	for _, u := range s.d.Users {
		hasPassword := u.PasswordHash != ""
		u.PasswordHash = ""
		u.MFASecret = ""
		u.RecoveryHashes = nil
		u.Groups = append([]string(nil), u.Groups...)
		v.Users = append(v.Users, UserView{u, hasPassword})
	}
	for _, g := range s.d.Groups {
		v.Groups = append(v.Groups, g)
	}
	for _, c := range s.d.Clients {
		c.SecretHash = ""
		v.Clients = append(v.Clients, c)
	}
	sort.Slice(v.Users, func(i, j int) bool { return v.Users[i].Username < v.Users[j].Username })
	sort.Slice(v.Groups, func(i, j int) bool { return v.Groups[i].Name < v.Groups[j].Name })
	sort.Slice(v.Clients, func(i, j int) bool { return v.Clients[i].ID < v.Clients[j].ID })
	return v
}
func (s *Store) User(name string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.d.Users[normalize(name)]
	u.Groups = append([]string(nil), u.Groups...)
	u.RecoveryHashes = append([]string(nil), u.RecoveryHashes...)
	return u, ok
}
func (s *Store) Authenticate(name, password string) (User, bool) {
	u, ok := s.User(name)
	good := verifyPassword(u.PasswordHash, password)
	return u, ok && u.CanLogin() && good
}
func (s *Store) Client(id string) (Client, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.d.Clients[id]
	return c, ok
}
func (s *Store) AddGroup(actor, name, description string) error {
	name = normalize(name)
	if !core.ValidName(name) || strings.HasPrefix(name, "ldap-") || len(description) > 256 {
		return ErrInvalid
	}
	return s.change(actor, "group.create", name, func(d *data) error {
		if _, ok := d.Groups[name]; ok {
			return ErrConflict
		}
		d.Groups[name] = Group{name, description}
		return nil
	})
}
func (s *Store) DeleteGroup(actor, name string) error {
	if name == AdminGroup {
		return ErrInvalid
	}
	return s.change(actor, "group.delete", name, func(d *data) error {
		if _, ok := d.Groups[name]; !ok {
			return ErrInvalid
		}
		removeGroup(d, name)
		return nil
	})
}

// RetireNetwork removes the reserved access group and revokes unused invitations,
// even when the group was never provisioned. Called within network retirement.
func (s *Store) RetireNetwork(actor, network string) error {
	if !core.ValidNetworkID(network) {
		return ErrInvalid
	}
	return s.change(actor, "network.retire", network, func(d *data) error {
		removeGroup(d, "tunnelbun-"+network)
		return nil
	})
}
func removeGroup(d *data, name string) {
	delete(d.Groups, name)
	for k, v := range d.Invitations {
		if "tunnelbun-"+v.Network == name && !v.Revoked && v.UsedBy == "" {
			v.Revoked = true
			d.Invitations[k] = v
		}
	}
	for k, u := range d.Users {
		if contains(u.Groups, name) {
			var g []string
			for _, v := range u.Groups {
				if v != name {
					g = append(g, v)
				}
			}
			u.Groups = g
			u.Version++
			d.Users[k] = u
		}
	}
}
func (s *Store) AddUser(actor, username, name, email, password string) error {
	username = normalize(username)
	if !core.ValidName(username) || len(name) > 256 || len(email) > 320 {
		return ErrInvalid
	}
	h, e := passwordHash(password)
	if e != nil {
		return e
	}
	id, e := core.Secret()
	if e != nil {
		return e
	}
	return s.change(actor, "user.create", username, func(d *data) error {
		if _, ok := d.Users[username]; ok {
			return ErrConflict
		}
		d.Users[username] = User{ID: id, Username: username, Name: name, Email: email, PasswordHash: h, Source: "local", Version: 1}
		return nil
	})
}
func (s *Store) EditUser(actor, username, name, email, password string, groups []string, disabled bool) error {
	if len(name) > 256 || len(email) > 320 {
		return ErrInvalid
	}
	var hash string
	var e error
	if password != "" {
		hash, e = passwordHash(password)
		if e != nil {
			return e
		}
	}
	return s.change(actor, "user.update", username, func(d *data) error {
		u, ok := d.Users[username]
		if !ok {
			return ErrInvalid
		}
		g := []string{}
		for _, v := range groups {
			if _, ok = d.Groups[v]; !ok {
				return ErrInvalid
			}
			if !contains(g, v) {
				g = append(g, v)
			}
		}
		sort.Strings(g)
		u.Name = name
		u.Email = email
		u.Groups = g
		u.Disabled = disabled
		if hash != "" {
			u.PasswordHash = hash
		}
		u.Version++
		d.Users[username] = u
		return nil
	})
}
func ValidRedirect(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" || strings.ContainsAny(u.Host, " ;\"'<>\t\r\n") || u.User != nil || u.Fragment != "" || u.Opaque != "" || strings.Contains(raw, "#") {
		return false
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return false
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return false
	}
	for _, k := range []string{"code", "state", "error", "error_description", "iss"} {
		if q.Has(k) {
			return false
		}
	}
	return len(raw) <= 2048
}
func (s *Store) AddClient(actor, id, name, redirect string, public bool) (string, error) {
	if !core.ValidName(id) || len(name) > 256 || !ValidRedirect(redirect) {
		return "", ErrInvalid
	}
	secret := ""
	var e error
	if !public {
		secret, e = core.Secret()
		if e != nil {
			return "", e
		}
	}
	c := Client{ID: id, Name: name, RedirectURI: redirect, Public: public, Version: 1}
	if !public {
		c.SecretHash = core.Hash(secret)
	}
	e = s.change(actor, "client.create", id, func(d *data) error {
		if _, ok := d.Clients[id]; ok {
			return ErrConflict
		} // random version prevents deleted/recreated client inheriting outstanding tokens
		v, e := core.Secret()
		if e != nil {
			return e
		}
		c.Version = binary.BigEndian.Uint64([]byte(v)[:8])
		d.Clients[id] = c
		return nil
	})
	if e != nil {
		return "", e
	}
	return secret, nil
}
func (s *Store) DeleteClient(actor, id string) error {
	return s.change(actor, "client.delete", id, func(d *data) error {
		if _, ok := d.Clients[id]; !ok {
			return ErrInvalid
		}
		delete(d.Clients, id)
		return nil
	})
}
func (s *Store) String() string { return fmt.Sprintf("identity registry: %s", s.path) }

// ResetAdminPassword is intended for an offline operator holding the state lock.
func (s *Store) ResetAdminPassword(username, password string) error {
	if password == "" {
		return ErrInvalid
	}
	u, ok := s.User(username)
	if !ok || !u.Admin() || !u.CanLogin() {
		return ErrInvalid
	}
	return s.EditUser(username, username, u.Name, u.Email, password, u.Groups, false)
}

func (s *Store) MFARequired() bool { s.mu.RLock(); defer s.mu.RUnlock(); return s.d.MFARequired }

// cloneData makes a private transaction candidate without encoding secrets or
// serializing the entire registry twice. All mutable nested slices are copied.
func cloneData(src data) data {
	d := src
	d.Users = maps.Clone(src.Users)
	for name, u := range d.Users {
		u.Groups = slices.Clone(u.Groups)
		u.RecoveryHashes = slices.Clone(u.RecoveryHashes)
		d.Users[name] = u
	}
	d.Groups = maps.Clone(src.Groups)
	d.Clients = maps.Clone(src.Clients)
	d.Invitations = maps.Clone(src.Invitations)
	d.Audit = slices.Clone(src.Audit)
	d.Key = slices.Clone(src.Key)
	d.RetiredKeys = slices.Clone(src.RetiredKeys)
	for i := range d.RetiredKeys {
		d.RetiredKeys[i].Public = slices.Clone(d.RetiredKeys[i].Public)
	}
	return d
}

// AccessRevision identifies the last durable identity mutation. Conservative:
// MFA and audit-only changes also invalidate the access reconciliation cache.
func (s *Store) AccessRevision() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.d.Audit) == 0 {
		return 0
	}
	return s.d.Audit[len(s.d.Audit)-1].Sequence
}
