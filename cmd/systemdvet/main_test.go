package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIDemoAndListRules(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"--list-rules"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for --list-rules, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "SV001") || !strings.Contains(out.String(), "SV014") {
		t.Fatalf("expected SV001..SV014 in --list-rules output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"--demo", "--fail-on", "high"}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for --demo, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "SV001") || !strings.Contains(out.String(), "UNSAFE") {
		t.Fatalf("unexpected --demo output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"--demo", "--format", "sarif", "--fail-on", "none"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for --fail-on none, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected SARIF 2.1.0 output:\n%s", out.String())
	}
}

func TestCLIStdinHardenedPass(t *testing.T) {
	hardened := `[Service]
User=app
ExecStart=/usr/bin/app
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
Restart=on-failure
RestartSec=5s
MemoryMax=256M
`
	var out, errBuf bytes.Buffer
	code := run([]string{"-"}, strings.NewReader(hardened), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for hardened stdin unit, got %d\nout=%s\nerr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "0 issues found") {
		t.Fatalf("unexpected stdout:\n%s", out.String())
	}
}
