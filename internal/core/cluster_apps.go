package core

import (
	"crypto/subtle"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Cluster connectors use dedicated execution-host identities. Their Kubernetes
// credentials and namespace authority remain on the connector machine.
func (s *Store) ClusterConnectorAuthorized(id, token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.data.ExecutionHosts[id]
	return ok && !h.Revoked && strings.HasPrefix(h.Name, "kube-") && token != "" &&
		subtle.ConstantTimeCompare([]byte(h.TokenHash), []byte(Hash(token))) == 1
}

// Pairable identities use a pending marker in the existing durable credential
// column. Only the first approved pairing or legacy-token setup can activate it.
var pairingHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Store) ClusterPairPending(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.data.ExecutionHosts[id]
	return ok && !h.Revoked && strings.HasPrefix(h.Name, "kube-") && strings.HasPrefix(h.TokenHash, "pair:")
}

func (s *Store) ApproveClusterPair(id, hash, actor string) error {
	if !pairingHash.MatchString(hash) {
		return ErrInvalid
	}
	return s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") || !strings.HasPrefix(h.TokenHash, "pair:") {
			return ErrDenied
		}
		h.TokenHash = hash
		d.ExecutionHosts[id] = h
		d.audit(actor, "cluster-connector.pair", id)
		return nil
	})
}

// IssueLegacyClusterToken is an explicit administrator alternative for a
// management host without a browser. It cannot rotate an active connector.
func (s *Store) IssueLegacyClusterToken(id, actor string) (string, error) {
	token, err := Secret()
	if err != nil {
		return "", err
	}
	err = s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") || !strings.HasPrefix(h.TokenHash, "pair:") {
			return ErrDenied
		}
		h.TokenHash = "pair:" + Hash(token)
		d.ExecutionHosts[id] = h
		d.audit(actor, "cluster-connector.legacy-token", id)
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// The advanced terminal-token path consumes the same pending marker, so it
// cannot subsequently be replaced by a browser pairing.
func (s *Store) ActivateLegacyCluster(id, token string) bool {
	if s.ClusterConnectorAuthorized(id, token) {
		return true
	}
	if token == "" {
		return false
	}
	hash := Hash(token)
	s.mu.Lock()
	candidate, ok := s.data.ExecutionHosts[id]
	pending := ok && !candidate.Revoked && strings.HasPrefix(candidate.Name, "kube-") &&
		subtle.ConstantTimeCompare([]byte(candidate.TokenHash), []byte("pair:"+hash)) == 1
	s.mu.Unlock()
	if !pending {
		return false
	}
	err := s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") ||
			subtle.ConstantTimeCompare([]byte(h.TokenHash), []byte("pair:"+hash)) != 1 {
			return ErrDenied
		}
		h.TokenHash = hash
		d.ExecutionHosts[id] = h
		d.audit("connector", "cluster-connector.legacy-activate", id)
		return nil
	})
	return err == nil
}

// Only operational metadata is persisted; no application commands, environment
// values, secrets, logs, or Kubernetes credentials enter the audit stream.
func (s *Store) AuditClusterApplication(id, action, name, actor string) error {
	return s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") {
			return ErrDenied
		}
		d.audit(actor, "cluster-app."+action, id+"/"+name)
		return nil
	})
}

var workspaceName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$`)

// SetAIWorkspace commits tracking and its audit event together.
func (s *Store) SetAIWorkspace(id, name, actor string, track bool) error {
	if !workspaceName.MatchString(name) || name == "default" || strings.HasPrefix(name, "kube-") {
		return ErrInvalid
	}
	return s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") {
			return ErrDenied
		}
		for i, n := range h.AIWorkspaces {
			if n == name {
				if track {
					return nil
				}
				h.AIWorkspaces = append(h.AIWorkspaces[:i], h.AIWorkspaces[i+1:]...)
				delete(h.AIPlans, name)
				d.ExecutionHosts[id] = h
				d.audit(actor, "cluster-app.ai-forget", id+"/"+name)
				return nil
			}
		}
		if !track {
			return nil
		}
		if len(h.AIWorkspaces) >= 8 {
			return ErrFull
		}
		h.AIWorkspaces = append(h.AIWorkspaces, name)
		sort.Strings(h.AIWorkspaces)
		d.ExecutionHosts[id] = h
		d.audit(actor, "cluster-app.ai-watch", id+"/"+name)
		return nil
	})
}

// AIWorkspaceNames returns only the bounded desired inventory, not a registry snapshot.
func (s *Store) AIWorkspaceNames(id string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.data.ExecutionHosts[id]
	if h.Revoked {
		return nil
	}
	return append([]string(nil), h.AIWorkspaces...)
}

// ClusterSetupRecord is historical, bounded operational metadata only.
// It is never evidence of live connector health or permission to run work.
type ClusterSetupRecord struct {
	Phase, Status string
	At            time.Time
}

func (p ClusterSetupRecord) Valid() bool {
	switch p.Phase {
	case "authorize", "namespace", "policy", "credentials", "configured", "service":
	default:
		return false
	}
	return p.Status == "running" || p.Status == "failed" || p.Status == "complete" || p.Status == "declined"
}

func (s *Store) RecordClusterSetup(id, token string, p ClusterSetupRecord) error {
	if !p.Valid() {
		return ErrInvalid
	}
	return s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") || token == "" ||
			subtle.ConstantTimeCompare([]byte(h.TokenHash), []byte(Hash(token))) != 1 {
			return ErrDenied
		}
		if h.ClusterSetup.Phase == p.Phase && h.ClusterSetup.Status == p.Status {
			return nil
		}
		p.At = time.Now().UTC()
		h.ClusterSetup = p
		d.ExecutionHosts[id] = h
		return nil
	})
}
