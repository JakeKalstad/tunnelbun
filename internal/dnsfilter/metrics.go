package dnsfilter

import (
	"bufio"
	"encoding/json"
	"io"
	"tunnelbun/internal/core"
	"strconv"
	"strings"
)

// ParseJournal reads dnsmasq log-queries=extra JSON records from journalctl.
// Correlation is by process and query serial; only actual local NXDOMAIN responses
// matching a query are counted as blocked. Upstream NXDOMAIN is not a block.
func ParseJournal(r io.Reader, includeNames bool) (core.DNSReport, error) {
	var out core.DNSReport
	out.Logging = true
	type entry struct {
		Message    string `json:"MESSAGE"`
		PID        string `json:"_PID"`
		Invocation string `json:"_SYSTEMD_INVOCATION_ID"`
	}
	type query struct {
		key string
		row core.DNSQuery
	}
	var rows []query
	active := map[string]int{}
	scan := bufio.NewScanner(io.LimitReader(r, 32<<20))
	scan.Buffer(make([]byte, 4096), 65536)
	lines := 0
	for scan.Scan() {
		lines++
		if lines > 12000 {
			out.Truncated = true
			break
		}
		var e entry
		if json.Unmarshal(scan.Bytes(), &e) != nil {
			continue
		}
		f := strings.Fields(e.Message)
		if len(f) > 0 && strings.HasPrefix(f[0], "dnsmasq") {
			f = f[1:]
		}
		if len(f) < 4 {
			continue
		}
		if _, err := strconv.ParseUint(f[0], 10, 64); err != nil {
			continue
		}
		key := e.Invocation + "/" + e.PID + "/" + f[0]
		action := f[2]
		name := strings.ToLower(strings.TrimSuffix(f[3], "."))
		if strings.HasPrefix(action, "query[") && strings.HasSuffix(action, "]") {
			if name == "tunnelbun-health.invalid" {
				delete(active, key)
				continue
			}
			typ := strings.TrimSuffix(strings.TrimPrefix(action, "query["), "]")
			if !domain(name) || len(typ) > 24 {
				continue
			}
			active[key] = len(rows)
			rows = append(rows, query{key, core.DNSQuery{Domain: name, Type: typ, Result: "Other"}})
			continue
		}
		i, ok := active[key]
		if !ok {
			continue
		}
		q := &rows[i].row
		switch action {
		case "config":
			if q.Domain == name && len(f) >= 6 && f[4] == "is" && f[5] == "NXDOMAIN" {
				q.Result = "Blocked"
			}
		case "forwarded":
			if q.Result != "Blocked" {
				q.Result = "Forwarded"
			}
		case "cached":
			if q.Result == "Other" {
				q.Result = "Cached"
			}
		}
	}
	if lines >= 12000 {
		out.Truncated = true
	}
	out.Queries = len(rows)
	for i := len(rows) - 1; i >= 0; i-- {
		q := rows[i].row
		switch q.Result {
		case "Blocked":
			out.Blocked++
		case "Forwarded":
			out.Forwarded++
		case "Cached":
			out.Cached++
		default:
			out.Other++
		}
		if includeNames && len(out.Rows) < 50 {
			out.Rows = append(out.Rows, q)
		}
	}
	return out, scan.Err()
}
