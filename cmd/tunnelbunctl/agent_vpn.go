package main

import (
	_ "embed"
	"fmt"
	"os"
	"runtime"
	"syscall"
)

//go:embed agent_vpn.py
var agentVPN string

func runAgentVPN(args []string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("agent VPN requires Linux")
	}
	// Never resolve the root interpreter from the invoking user's PATH.
	p := "/usr/bin/python3"
	_, e := os.Stat(p)
	if e != nil {
		return e
	}
	return syscall.Exec(p, append([]string{p, "-I", "-c", agentVPN}, args...), os.Environ())
}
