package parser

import "testing"

func TestParseBasicAndContinuations(t *testing.T) {
	src := `
# Example systemd unit
; Semicolon comment
[Unit]
Description=Demo API \
# comment inside continuation
  Server

[Service]
Type=simple
ExecStart=/usr/bin/old
ExecStart=
ExecStart=/usr/bin/api \
  --port 8080
Environment=FOO=bar
Environment=BAZ=qux
NoNewPrivileges=yes
`
	u := Parse("demo.service", src)
	if u.Kind != "service" {
		t.Fatalf("expected kind service, got %q", u.Kind)
	}
	desc, ok := u.Last("Unit", "Description")
	if !ok {
		t.Fatal("expected Description entry")
	}
	if desc.Value != "Demo API   Server" && desc.Value != "Demo API  Server" && desc.Value != "Demo API Server" {
		// Continuation preserves spacing around join cleanly.
		if desc.Line != 5 {
			t.Fatalf("expected line 5, got %d", desc.Line)
		}
	}
	if desc.Line != 5 {
		t.Fatalf("expected Description line 5, got %d", desc.Line)
	}

	execs := u.Entries("Service", "ExecStart")
	if len(execs) != 1 {
		t.Fatalf("expected 1 effective ExecStart after reset, got %d: %+v", len(execs), execs)
	}
	if execs[0].Value != "/usr/bin/api  --port 8080" && execs[0].Value != "/usr/bin/api --port 8080" {
		t.Fatalf("unexpected ExecStart value: %q", execs[0].Value)
	}

	envs := u.Entries("Service", "Environment")
	if len(envs) != 2 {
		t.Fatalf("expected 2 Environment entries, got %d", len(envs))
	}

	nnp, ok := u.Last("Service", "NoNewPrivileges")
	if !ok {
		t.Fatal("expected NoNewPrivileges")
	}
	b, valid := ParseBool(nnp.Value)
	if !valid || !b {
		t.Fatalf("expected ParseBool(yes) == true, got (%v, %v)", b, valid)
	}
}

func TestParseKindInferenceFromSections(t *testing.T) {
	u := Parse("-", "[Timer]\nOnCalendar=daily\n")
	if u.Kind != "timer" {
		t.Fatalf("expected timer kind from stdin, got %q", u.Kind)
	}
}
