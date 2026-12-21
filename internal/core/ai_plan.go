package core

import (
	"regexp"
	"sort"
	"strings"
)

var planRepo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)
var planRevision = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)
var planImage = regexp.MustCompile(`^[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}$`)

// AIPlan is a reviewed, immutable deployment preference record, not a runnable
// command, authorization, readiness assertion, model content or application log.
type AIPlan struct {
	Namespace, Model, Revision, VLLM, Pipkin, PVC, Retention, Binding string
	MemoryMiB, ContextTokens, StorageGiB                              int
}

func (p AIPlan) Valid() bool {
	return workspaceName.MatchString(p.Namespace) && p.Namespace != "default" && !strings.HasPrefix(p.Namespace, "kube-") &&
		workspaceName.MatchString(p.PVC) && planRepo.MatchString(p.Model) && planRevision.MatchString(p.Revision) &&
		planImage.MatchString(p.VLLM) && planImage.MatchString(p.Pipkin) && pairingHash.MatchString(p.Binding) &&
		(p.Retention == "standard" || p.Retention == "zdr") &&
		p.MemoryMiB >= 2048 && p.MemoryMiB <= 1048576 && p.ContextTokens >= 256 && p.ContextTokens <= 262144 &&
		p.StorageGiB >= 5 && p.StorageGiB <= 500
}

// Track and save the confirmed inputs atomically. Never silently replace the
// plan for a namespace that may already have local resources.
func (s *Store) SaveAIPlan(id, actor string, p AIPlan) error {
	if !p.Valid() {
		return ErrInvalid
	}
	return s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") {
			return ErrDenied
		}
		if old, exists := h.AIPlans[p.Namespace]; exists {
			if old == p {
				return nil
			}
			return ErrInvalid
		}
		tracked := false
		for _, ns := range h.AIWorkspaces {
			if ns == p.Namespace {
				tracked = true
				break
			}
		}
		if !tracked {
			if len(h.AIWorkspaces) >= 8 {
				return ErrFull
			}
			h.AIWorkspaces = append(h.AIWorkspaces, p.Namespace)
			sort.Strings(h.AIWorkspaces)
		}
		if h.AIPlans == nil {
			h.AIPlans = map[string]AIPlan{}
		}
		h.AIPlans[p.Namespace] = p
		d.ExecutionHosts[id] = h
		d.audit(actor, "cluster-app.ai-plan", id+"/"+p.Namespace)
		return nil
	})
}
