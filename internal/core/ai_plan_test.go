package core

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestAIPlanImmutableAndDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	s, err := openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := s.RegisterExecutionHost("kube-test", "admin")
	if err != nil {
		t.Fatal(err)
	}
	p := AIPlan{Namespace: "ai-test", Model: "Qwen/Qwen3-0.6B", Revision: strings.Repeat("a", 40), VLLM: "vllm/vllm@sha256:" + strings.Repeat("a", 64), Pipkin: "ghcr.io/pipkin@sha256:" + strings.Repeat("b", 64), PVC: "models", Retention: "zdr", Binding: Hash("binding"), MemoryMiB: 8192, ContextTokens: 4096, StorageGiB: 20}
	if err := s.SaveAIPlan(h.ID, "admin", p); err != nil {
		t.Fatal(err)
	}
	s, err = openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	d := s.Snapshot()
	if d.ExecutionHosts[h.ID].AIPlans[p.Namespace] != p || len(s.AIWorkspaceNames(h.ID)) != 1 {
		t.Fatal("plan or watch missing after restart")
	}
	changed := p
	changed.ContextTokens = 8192
	if err := s.SaveAIPlan(h.ID, "admin", changed); err == nil {
		t.Fatal("changed plan silently replaced")
	}
	d.ExecutionHosts[h.ID].AIPlans[p.Namespace] = changed
	if s.Snapshot().ExecutionHosts[h.ID].AIPlans[p.Namespace] != p {
		t.Fatal("snapshot alias")
	}
	if err := s.SetAIWorkspace(h.ID, p.Namespace, "admin", false); err != nil {
		t.Fatal(err)
	}
	if len(s.Snapshot().ExecutionHosts[h.ID].AIPlans) != 0 {
		t.Fatal("forgotten plan retained")
	}
}
