package analyzer

// Severity represents the impact level of a systemdvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank returns an integer ordering (critical=4, high=3, medium=2, low=1, none=0).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a static audit check performed by systemdvet.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single rule violation detected in a systemd unit file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Section  string   `json:"section,omitempty"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// UnitScore summarizes the security & reliability posture of a single unit file.
type UnitScore struct {
	File     string `json:"file"`
	Kind     string `json:"kind"`
	Score    int    `json:"score"`    // 0-100 (higher is harder/safer)
	Exposure string `json:"exposure"` // SAFE, MEDIUM, EXPOSED, UNSAFE
	Findings int    `json:"findings"`
}

// Rules is the canonical ordered catalog of all systemdvet rules.
var Rules = []Rule{
	{
		ID:          "SV001",
		Name:        "hardcoded-env-secret",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded credential in Environment=",
		Description: "Inline secrets in unit files are world-readable in /etc/systemd/system, systemctl cat, and process metadata.",
		Fix:         "Use LoadCredential= or EnvironmentFile= pointing to a 0600 root-owned file.",
	},
	{
		ID:          "SV002",
		Name:        "dangerous-capabilities",
		Severity:    SeverityCritical,
		Category:    "privilege",
		CWE:         "CWE-250",
		Title:       "Dangerous Linux capability granted",
		Description: "High-risk capabilities such as CAP_SYS_ADMIN, CAP_SYS_PTRACE, or CAP_SYS_MODULE allow full host compromise.",
		Fix:         "Remove dangerous capabilities from AmbientCapabilities= and drop them via CapabilityBoundingSet=.",
	},
	{
		ID:          "SV003",
		Name:        "unsafe-exec-command",
		Severity:    SeverityCritical,
		Category:    "execution",
		CWE:         "CWE-78",
		Title:       "Unsafe ExecStart* command or path",
		Description: "Executing remote scripts via curl|sh, running binaries from /tmp or /dev/shm, or using relative executable paths enables tampering and command injection.",
		Fix:         "Invoke an absolute, root-owned binary path (e.g. /usr/local/bin/app) without piping remote scripts into a shell.",
	},
	{
		ID:          "SV004",
		Name:        "run-as-root",
		Severity:    SeverityHigh,
		Category:    "privilege",
		CWE:         "CWE-250",
		Title:       "Service runs as root",
		Description: "Services without User= or DynamicUser=yes execute with UID 0, maximizing blast radius if compromised.",
		Fix:         "Set User=<dedicated-user> (and Group=) or DynamicUser=yes in [Service].",
	},
	{
		ID:          "SV005",
		Name:        "missing-no-new-privileges",
		Severity:    SeverityHigh,
		Category:    "privilege",
		CWE:         "CWE-269",
		Title:       "NoNewPrivileges=yes not enabled",
		Description: "Without NoNewPrivileges=yes, the service and its children can escalate privileges via setuid/setgid binaries or file capabilities.",
		Fix:         "Add NoNewPrivileges=yes under [Service].",
	},
	{
		ID:          "SV006",
		Name:        "missing-protect-system",
		Severity:    SeverityHigh,
		Category:    "filesystem",
		CWE:         "CWE-732",
		Title:       "ProtectSystem= not hardened",
		Description: "Without ProtectSystem=strict (or full), a compromised service can modify OS binaries, libraries, or /etc configuration.",
		Fix:         "Add ProtectSystem=strict and explicitly allow writable directories via StateDirectory= or ReadWritePaths=.",
	},
	{
		ID:          "SV007",
		Name:        "missing-protect-home",
		Severity:    SeverityHigh,
		Category:    "filesystem",
		CWE:         "CWE-732",
		Title:       "ProtectHome= not enabled",
		Description: "Without ProtectHome=yes, the service can read or modify SSH keys, shell history, and credentials under /home and /root.",
		Fix:         "Add ProtectHome=yes (or ProtectHome=read-only if read access is required) under [Service].",
	},
	{
		ID:          "SV008",
		Name:        "missing-private-tmp",
		Severity:    SeverityMedium,
		Category:    "filesystem",
		CWE:         "CWE-377",
		Title:       "PrivateTmp=yes not enabled",
		Description: "Sharing the host /tmp directory exposes services to symlink attacks and cross-service temporary file leakage.",
		Fix:         "Add PrivateTmp=yes under [Service].",
	},
	{
		ID:          "SV009",
		Name:        "missing-private-devices",
		Severity:    SeverityMedium,
		Category:    "isolation",
		CWE:         "CWE-250",
		Title:       "PrivateDevices=yes not enabled",
		Description: "Without PrivateDevices=yes, the service retains access to host physical device nodes under /dev.",
		Fix:         "Add PrivateDevices=yes under [Service] unless direct hardware access is required.",
	},
	{
		ID:          "SV010",
		Name:        "missing-kernel-protection",
		Severity:    SeverityMedium,
		Category:    "isolation",
		CWE:         "CWE-250",
		Title:       "Missing kernel & cgroup protection directives",
		Description: "Services should mount /proc/sys, kernel modules, and cgroup hierarchies read-only to prevent kernel tampering.",
		Fix:         "Add ProtectKernelTunables=yes, ProtectKernelModules=yes, and ProtectControlGroups=yes under [Service].",
	},
	{
		ID:          "SV011",
		Name:        "unsafe-restart-policy",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Missing or unthrottled Restart= policy",
		Description: "Long-running services without Restart= will stay down after crashes, while Restart= without RestartSec= can trigger tight crash-loop storms.",
		Fix:         "Set Restart=on-failure with RestartSec=5s under [Service].",
	},
	{
		ID:          "SV012",
		Name:        "unsafe-kill-or-stop",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Unsafe KillMode=none or unbounded TimeoutStopSec=",
		Description: "KillMode=none leaves orphaned child processes running after stop, and TimeoutStopSec=0/infinity can hang reboots indefinitely.",
		Fix:         "Use KillMode=control-group (default) and set a bounded TimeoutStopSec= (e.g. 30s).",
	},
	{
		ID:          "SV013",
		Name:        "missing-resource-limits",
		Severity:    SeverityLow,
		Category:    "reliability",
		CWE:         "CWE-770",
		Title:       "No MemoryMax=/MemoryHigh= or TasksMax= limits",
		Description: "Unbounded memory and process counts allow a memory leak or fork storm in one service to destabilize the entire host.",
		Fix:         "Set MemoryMax= (or MemoryHigh=) and TasksMax= under [Service].",
	},
	{
		ID:          "SV014",
		Name:        "unit-reliability-trap",
		Severity:    SeverityLow,
		Category:    "reliability",
		Title:       "Unit-specific reliability or permission trap",
		Description: "Detects Type=forking services missing PIDFile=, timers without a trigger or Persistent=yes, and sockets with world-writable SocketMode/DirectoryMode.",
		Fix:         "Add PIDFile= for forking services, set OnCalendar=+Persistent=yes on timers, and restrict SocketMode to 0660 or tighter.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule looks up a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
