# systemdvet

Zero-dependency static security, sandboxing, and reliability linter for systemd unit files (`.service`, `.timer`, `.socket`, `.mount`, and drop-in `.conf` overrides) — runs anywhere in CI without systemd PID 1.

[中文文档](README_CN.md)

## Why systemdvet?

`systemd-analyze security` only runs on a live Linux host with systemd PID 1 and D-Bus, making it impossible to gate pull requests in minimal CI containers or on macOS/Windows developer machines. `systemdvet` brings offline, deterministic systemd hardening audits with a 0–100 hardening score and SARIF 2.1.0 output for GitHub Code Scanning.

- **Zero dependencies**: Single Go 1.22+ binary using only the standard library — no Python runtime, no `strace`, no live systemd daemon.
- **14 security & reliability rules (`SV001`–`SV014`)**: Catches inline secrets in `Environment=`, dangerous capabilities (`CAP_SYS_ADMIN`), `curl|sh` or `/tmp` `ExecStart=`, root services, missing `NoNewPrivileges`/`ProtectSystem`/`ProtectHome`/`PrivateTmp`/`PrivateDevices`/kernel guards, crash-loop `Restart=` policies, `KillMode=none`, missing resource limits, and `.timer`/`.socket` traps.
- **Hardening score & exposure grade**: Computes a 0–100 posture score (`SAFE`, `MEDIUM`, `EXPOSED`, `UNSAFE`) per unit file.
- **CI-native outputs**: Table, JSON, and **SARIF 2.1.0** with CWE tags, `--fail-on`, `--ignore`, recursive directory walking, and stdin (`-`).
- **Drop-in aware**: Recognizes `*.service.d/*.conf` overrides and flags explicit weakening without noisy false positives.

## Install

```bash
go install github.com/zhaizhoux/systemdvet/cmd/systemdvet@latest
```

Or build from source:

```bash
git clone https://github.com/zhaizhoux/systemdvet.git
cd systemdvet
go build -o systemdvet ./cmd/systemdvet
```

## Quick Start

Try the built-in demo unit immediately:

```bash
systemdvet --demo
```

Scan a directory of unit files or pipe from stdin:

```bash
systemdvet ./deploy/systemd/
systemdvet --format sarif --fail-on medium /etc/systemd/system/app.service > results.sarif
cat my-app.service | systemdvet -
```

### Real CLI Output (`systemdvet --demo --fail-on none`)

```text
UNIT  demo/payment-worker.service (service) — hardening score 0/100 [UNSAFE] (13 issue(s))

CRITICAL SV001 demo/payment-worker.service:8  Environment= sets secret-like variable "DB_PASSWORD" inline in unit file
         fix: Use LoadCredential= or EnvironmentFile= pointing to a 0600 root-owned file.
CRITICAL SV002 demo/payment-worker.service:9  AmbientCapabilities= grants high-risk capability CAP_SYS_ADMIN
         fix: Remove dangerous capabilities from AmbientCapabilities= and drop them via CapabilityBoundingSet=.
CRITICAL SV003 demo/payment-worker.service:10  ExecStart= executes or references a world-writable temp path ("/tmp/payment-worker")
         fix: Invoke an absolute, root-owned binary path (e.g. /usr/local/bin/app) without piping remote scripts into a shell.
HIGH     SV006 demo/payment-worker.service:5  Missing ProtectSystem=strict (or full) in [Service]
         fix: Add ProtectSystem=strict and explicitly allow writable directories via StateDirectory= or ReadWritePaths=.
HIGH     SV007 demo/payment-worker.service:5  Missing ProtectHome=yes in [Service]
         fix: Add ProtectHome=yes (or ProtectHome=read-only if read access is required) under [Service].
HIGH     SV004 demo/payment-worker.service:7  Service explicitly runs as root (User=root)
         fix: Set User=<dedicated-user> (and Group=) or DynamicUser=yes in [Service].
HIGH     SV005 demo/payment-worker.service:11  NoNewPrivileges=no disables privilege-escalation guard
         fix: Add NoNewPrivileges=yes under [Service].
MEDIUM   SV008 demo/payment-worker.service:5  Missing PrivateTmp=yes in [Service]
         fix: Add PrivateTmp=yes under [Service].
MEDIUM   SV009 demo/payment-worker.service:5  Missing PrivateDevices=yes in [Service]
         fix: Add PrivateDevices=yes under [Service] unless direct hardware access is required.
MEDIUM   SV010 demo/payment-worker.service:5  Missing kernel isolation directives: ProtectKernelTunables=yes, ProtectKernelModules=yes, ProtectControlGroups=yes
         fix: Add ProtectKernelTunables=yes, ProtectKernelModules=yes, and ProtectControlGroups=yes under [Service].
MEDIUM   SV012 demo/payment-worker.service:12  KillMode=none leaves child processes orphaned when the service stops
         fix: Use KillMode=control-group (default) and set a bounded TimeoutStopSec= (e.g. 30s).
MEDIUM   SV011 demo/payment-worker.service:13  Restart=always is set without RestartSec= (defaults to 100ms, risking crash-loop storms)
         fix: Set Restart=on-failure with RestartSec=5s under [Service].
LOW      SV013 demo/payment-worker.service:5  Service defines neither MemoryMax=/MemoryHigh= nor TasksMax= resource limits
         fix: Set MemoryMax= (or MemoryHigh=) and TasksMax= under [Service].

Summary: 1 file(s) scanned, 13 issue(s) (critical=3 high=4 medium=5 low=1)
```

## Rules (`systemdvet --list-rules`)

| ID | Severity | Category | CWE | Check |
| --- | --- | --- | --- | --- |
| `SV001` | CRITICAL | secrets | CWE-798 | Hardcoded credential in `Environment=` |
| `SV002` | CRITICAL | privilege | CWE-250 | Dangerous Linux capability granted |
| `SV003` | CRITICAL | execution | CWE-78 | Unsafe `ExecStart*` command or path |
| `SV004` | HIGH | privilege | CWE-250 | Service runs as root |
| `SV005` | HIGH | privilege | CWE-269 | `NoNewPrivileges=yes` not enabled |
| `SV006` | HIGH | filesystem | CWE-732 | `ProtectSystem=` not hardened |
| `SV007` | HIGH | filesystem | CWE-732 | `ProtectHome=` not enabled |
| `SV008` | MEDIUM | filesystem | CWE-377 | `PrivateTmp=yes` not enabled |
| `SV009` | MEDIUM | isolation | CWE-250 | `PrivateDevices=yes` not enabled |
| `SV010` | MEDIUM | isolation | CWE-250 | Missing kernel & cgroup protection directives |
| `SV011` | MEDIUM | reliability | - | Missing or unthrottled `Restart=` policy |
| `SV012` | MEDIUM | reliability | - | Unsafe `KillMode=none` or unbounded `TimeoutStopSec=` |
| `SV013` | LOW | reliability | CWE-770 | No `MemoryMax=`/`MemoryHigh=` or `TasksMax=` limits |
| `SV014` | LOW | reliability | - | Unit-specific reliability or permission trap (`.service`/`.timer`/`.socket`) |

## Comparison

| Tool | Runs offline (CI / macOS / Containers) | Zero dependencies | Secret & reliability checks | SARIF 2.1.0 |
| --- | --- | --- | --- | --- |
| **systemdvet** | Yes | Yes (Go stdlib) | Yes | Yes |
| `systemd-analyze security` | No (requires Linux PID 1) | OS-bundled | Sandboxing only | No |
| `systemdlint` | Yes | No (Python + deps) | Mostly syntax | No |
| `shh` | No (live Linux + `strace`) | Binary | Runtime profile only | No |

## License

MIT
