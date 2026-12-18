package identity

import (
	"errors"
	"sort"
	"strings"
	"time"

	"tunnelbun/internal/core"
)

// Invitation is a single-use capability. Only its SHA-256 digest is persisted.
// It grants exactly one non-administrator network group.
type Invitation struct {
	ID, Network, Issuer, Recipient string
	Created, Expires               time.Time
	UsedBy                         string
	Revoked                        bool
}

func (v Invitation) Pending() bool {
	return !v.Revoked && v.UsedBy == "" && time.Now().Before(v.Expires)
}
func (v Invitation) Status() string {
	if v.Revoked {
		return "Revoked"
	}
	if v.UsedBy != "" {
		return "Accepted"
	}
	if !time.Now().Before(v.Expires) {
		return "Expired"
	}
	return "Pending"
}

var ErrInvitation = errors.New("invitation unavailable or not valid for this account")

func (s *Store) CreateInvitation(actor, network, recipient string, ttl time.Duration) (string, error) {
	recipient = normalize(recipient)
	if !core.ValidNetworkID(network) || (recipient != "" && !core.ValidName(recipient)) || ttl < time.Minute || ttl > 7*24*time.Hour {
		return "", ErrInvalid
	}
	raw, e := core.Secret()
	if e != nil {
		return "", e
	}
	id := core.Hash(raw)
	e = s.change(actor, "invitation.create", network, func(d *data) error {
		if d.Invitations == nil {
			d.Invitations = map[string]Invitation{}
		}
		now := time.Now().UTC()
		for k, v := range d.Invitations {
			if !v.Pending() && now.Sub(v.Expires) > 7*24*time.Hour {
				delete(d.Invitations, k)
			}
		}
		if len(d.Invitations) >= 512 {
			oldest := ""
			var at time.Time
			for k, v := range d.Invitations {
				if !v.Pending() && (oldest == "" || v.Created.Before(at)) {
					oldest = k
					at = v.Created
				}
			}
			if oldest == "" {
				return ErrConflict
			}
			delete(d.Invitations, oldest)
		}
		group := "tunnelbun-" + network
		if _, ok := d.Groups[group]; !ok {
			d.Groups[group] = Group{group, "Network access for " + network}
		}
		d.Invitations[id] = Invitation{ID: id, Network: network, Issuer: actor, Recipient: recipient, Created: now, Expires: now.Add(ttl)}
		return nil
	})
	if e != nil {
		return "", e
	}
	return raw, nil
}
func (s *Store) Invitations() []Invitation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Invitation
	for _, v := range s.d.Invitations {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}
func invitation(d *data, raw string) (Invitation, bool) {
	v, ok := d.Invitations[core.Hash(raw)]
	if !ok || len(raw) != 43 || !v.Pending() || !core.ValidNetworkID(v.Network) {
		return Invitation{}, false
	}
	u, ok := d.Users[v.Issuer]
	if !ok || !u.Admin() || !u.CanLogin() {
		return Invitation{}, false
	}
	if _, ok := d.Groups["tunnelbun-"+v.Network]; !ok {
		return Invitation{}, false
	}
	return v, true
}
func (s *Store) Invitation(raw string) (Invitation, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return invitation(&s.d, raw)
}
func (s *Store) RevokeInvitation(actor, id string) error {
	return s.change(actor, "invitation.revoke", id, func(d *data) error {
		v, ok := d.Invitations[id]
		if !ok || !v.Pending() {
			return ErrInvitation
		}
		v.Revoked = true
		d.Invitations[id] = v
		return nil
	})
}

// RedeemInvitation commits membership and consumption in the same snapshot.
// Existing accounts must present a verified session version. New accounts cannot overwrite any existing user.
func (s *Store) RedeemInvitation(raw, username, name, password string, existing bool, version uint64) (User, error) {
	username = normalize(username)
	name = strings.TrimSpace(name)
	if !core.ValidName(username) || len(name) > 256 {
		return User{}, ErrInvalid
	}
	v, ok := s.Invitation(raw)
	if !ok || (v.Recipient != "" && v.Recipient != username) {
		return User{}, ErrInvitation
	}
	var hash, id string
	var e error
	if !existing {
		hash, e = passwordHash(password)
		if e != nil {
			return User{}, e
		}
		id, e = core.Secret()
		if e != nil {
			return User{}, e
		}
	}
	var result User
	e = s.change(v.Issuer, "invitation.accept", username, func(d *data) error {
		v, ok := invitation(d, raw)
		if !ok || (v.Recipient != "" && v.Recipient != username) {
			return ErrInvitation
		}
		u, found := d.Users[username]
		if existing {
			if !found || !u.CanLogin() || u.Version != version {
				return ErrInvitation
			}
		} else {
			if found {
				return ErrConflict
			}
			u = User{ID: id, Username: username, Name: name, PasswordHash: hash, Source: "local", Version: 1}
		}
		group := "tunnelbun-" + v.Network
		if !contains(u.Groups, group) {
			u.Groups = append(u.Groups, group)
			sort.Strings(u.Groups)
			if existing {
				u.Version++
			}
		}
		d.Users[username] = u
		v.UsedBy = username
		d.Invitations[v.ID] = v
		result = u
		return nil
	})
	return result, e
}
