package agent

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/dnsfilter"
)

func ReportDNS(ctx context.Context, s State, source string, includeNames bool) (core.DNSReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cfg, e := FetchConfig(ctx, s)
	if e != nil {
		return core.DNSReport{}, e
	}
	if !cfg.Gateway || !cfg.GatewayDNS {
		return core.DNSReport{}, core.ErrDenied
	}
	if cfg.ZeroDataRetention {
		return core.DNSReport{}, nil
	}
	var r core.DNSReport
	b, e := os.ReadFile("/etc/tunnelbun/dnsmasq.conf")
	if e != nil {
		r.Error = "Resolver configuration unavailable"
	} else {
		r.Rules = strings.Count(string(b), "\naddress=/")
		r.Logging = strings.Contains(string(b), "\nlog-queries=extra\n")
		if r.Logging {
			cmd := exec.CommandContext(ctx, "journalctl", "-u", "tunnelbun-dns.service", "--since=-5min", "-n", "12000", "-o", "json", "--no-pager")
			pipe, err := cmd.StdoutPipe()
			if err == nil {
				err = cmd.Start()
			}
			if err == nil {
				p, err2 := dnsfilter.ParseJournal(pipe, includeNames)
				if err2 != nil {
					err = err2
				}
				pipe.Close()
				if wait := cmd.Wait(); err == nil {
					err = wait
				}
				p.Rules = r.Rules
				r = p
			}
			if err != nil {
				r.Error = "DNS journal could not be read"
			}
		}
	}
	if info, e := os.Stat(source); e == nil {
		r.SourceUpdated = info.ModTime().UTC()
	}
	cl, e := controllerHTTP(s)
	if e != nil {
		return r, e
	}
	_, e = request(ctx, cl, "POST", s.Server+"/api/v1/nodes/"+s.ID+"/dns-report", s.Token, r, nil)
	return r, e
}
