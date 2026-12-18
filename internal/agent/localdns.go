package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"tunnelbun/internal/core"
)

// Configure systemd-resolved per-link, never overwrite /etc/resolv.conf.
// Explicit opt-in for a gateway; managed clients use the advertised resolver.
func LocalDNS(ctx context.Context, s State, c core.Config, disable bool) error {
	ok, e := owned(ctx, s)
	if e != nil || !ok {
		return fmt.Errorf("managed WireGuard interface is not ready")
	}
	if disable {
		return exec.CommandContext(ctx, "resolvectl", "revert", s.Interface).Run()
	}
	a, b := c.DNS, c.DNS6
	if c.Gateway && c.GatewayDNS {
		a, b = c.IP, c.IP6
	}
	if a == "" {
		return fmt.Errorf("DNS filtering not enabled for this network")
	}
	if !dnsHealthy(ctx, a) {
		return fmt.Errorf("Tunnelbun DNS at %s did not answer its health probe", a)
	}
	args := []string{"dns", s.Interface, a}
	if b != "" && dnsHealthy(ctx, b) {
		args = append(args, b)
	}
	if out, e := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput(); e != nil {
		return fmt.Errorf("resolvectl dns: %w: %s", e, strings.TrimSpace(string(out)))
	}
	if out, e := exec.CommandContext(ctx, "resolvectl", "domain", s.Interface, "~.").CombinedOutput(); e != nil {
		_ = LocalDNS(ctx, s, c, true)
		return fmt.Errorf("resolvectl domain: %w: %s", e, strings.TrimSpace(string(out)))
	}
	return nil
}

// LocalDNSOptIn is a host-local preference, bound to the enrolled identity.
func (s State) LocalDNSOptIn() bool {
	if s.localDNSPreferencePath == "" {
		return false
	}
	b, err := core.ReadPrivateState(s.localDNSPreferencePath)
	var id string
	return err == nil && json.Unmarshal(b, &id) == nil && id == s.ID
}

func (s State) SetLocalDNSPreference(enable bool) error {
	if s.localDNSPreferencePath == "" {
		return fmt.Errorf("load enrolled state before setting local DNS preference")
	}
	if enable {
		return core.Save(s.localDNSPreferencePath, s.ID)
	}
	err := os.Remove(s.localDNSPreferencePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
