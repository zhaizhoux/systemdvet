package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/zhaizhoux/systemdvet/internal/parser"
)

// Options controls which rules are evaluated and how results are filtered.
type Options struct {
	Ignore map[string]bool
}

// Result holds all findings and per-unit hardening scores from an audit run.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []UnitScore `json:"scores"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize aggregates findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn severity.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsUnitFile reports whether a filename looks like a systemd unit or drop-in file.
func IsUnitFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".service", ".timer", ".socket", ".mount":
		return true
	case ".conf":
		// Include systemd drop-in directories like foo.service.d/override.conf
		dir := strings.ToLower(filepath.Base(filepath.Dir(path)))
		return strings.HasSuffix(dir, ".service.d") ||
			strings.HasSuffix(dir, ".timer.d") ||
			strings.HasSuffix(dir, ".socket.d") ||
			strings.HasSuffix(dir, ".mount.d")
	default:
		return false
	}
}

// AnalyzePaths scans one or more files or directories recursively for systemd unit files.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsUnitFile(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		unit := parser.Parse(f, string(data))
		findings, score := AnalyzeUnit(unit, opts)
		res.FilesScanned++
		res.Findings = append(res.Findings, findings...)
		res.Scores = append(res.Scores, score)
	}
	sortFindings(res.Findings)
	return res, nil
}

// AnalyzeContent parses and audits a single unit from raw text (e.g. stdin or --demo).
func AnalyzeContent(name, content string, opts Options) Result {
	unit := parser.Parse(name, content)
	findings, score := AnalyzeUnit(unit, opts)
	sortFindings(findings)
	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores:       []UnitScore{score},
	}
}

// AnalyzeUnit runs all applicable rules against a parsed systemd unit.
func AnalyzeUnit(u *parser.Unit, opts Options) ([]Finding, UnitScore) {
	var findings []Finding
	emit := func(ruleID, section string, line int, msg string) {
		if opts.Ignore[ruleID] {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		if line <= 0 {
			line = u.SectionLine(section)
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     u.Path,
			Line:     line,
			Section:  section,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	isDropIn := u.Kind == "dropin"

	if u.HasSection("Service") {
		checkServiceSecrets(u, emit)
		checkServiceCapabilities(u, emit)
		checkServiceExecCommands(u, emit)
		if !isDropIn {
			checkServiceUser(u, emit)
			checkServiceHardening(u, emit)
			checkServiceReliability(u, emit)
			checkServiceResourceLimits(u, emit)
		} else {
			checkDropInExplicitWeakening(u, emit)
		}
	}

	if u.HasSection("Timer") {
		checkTimerTraps(u, isDropIn, emit)
	}

	if u.HasSection("Socket") {
		checkSocketTraps(u, emit)
	}

	score := computeUnitScore(u.Path, u.Kind, findings)
	return findings, score
}

var (
	secretKeyPattern = regexp.MustCompile(`(?i)(^|_)(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|CLIENT_?SECRET|SIGNING_?KEY|CREDENTIAL)($|_)`)
	urlCredPattern   = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	pipeShellPattern = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|da|z|k)?sh\b`)
	tmpExecPattern   = regexp.MustCompile(`(^|\s)(/tmp/|/var/tmp/|/dev/shm/)`)
)

var dangerousCaps = map[string]bool{
	"CAP_SYS_ADMIN":       true,
	"CAP_SYS_PTRACE":      true,
	"CAP_SYS_MODULE":      true,
	"CAP_DAC_OVERRIDE":    true,
	"CAP_DAC_READ_SEARCH": true,
	"CAP_NET_ADMIN":       true,
	"CAP_SETUID":          true,
	"CAP_SETGID":          true,
	"CAP_SYS_RAWIO":       true,
	"CAP_BPF":             true,
	"CAP_ALL":             true,
}

func checkServiceSecrets(u *parser.Unit, emit func(string, string, int, string)) {
	for _, entry := range u.Entries("Service", "Environment") {
		assignments := splitShellWords(entry.Value)
		for _, assign := range assignments {
			eq := strings.IndexByte(assign, '=')
			if eq <= 0 {
				continue
			}
			k := strings.TrimSpace(assign[:eq])
			v := strings.TrimSpace(assign[eq+1:])
			if v == "" || isPlaceholderValue(v) {
				continue
			}
			if secretKeyPattern.MatchString(k) {
				emit("SV001", "Service", entry.Line, fmt.Sprintf("Environment= sets secret-like variable %q inline in unit file", k))
				break
			}
			if urlCredPattern.MatchString(v) {
				emit("SV001", "Service", entry.Line, fmt.Sprintf("Environment= embeds credentials inside URL for %q", k))
				break
			}
		}
	}
}

func isPlaceholderValue(v string) bool {
	lower := strings.ToLower(strings.Trim(v, `"'`))
	if strings.HasPrefix(lower, "$") || strings.HasPrefix(lower, "%") || strings.HasPrefix(lower, "${") {
		return true
	}
	if strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">") {
		return true
	}
	switch lower {
	case "", "none", "null", "false", "true", "changeme", "replace_me", "placeholder", "xxx":
		return true
	}
	return false
}

func checkServiceCapabilities(u *parser.Unit, emit func(string, string, int, string)) {
	for _, key := range []string{"AmbientCapabilities", "CapabilityBoundingSet"} {
		for _, entry := range u.Entries("Service", key) {
			trimmed := strings.TrimSpace(entry.Value)
			// CapabilityBoundingSet=~CAP_SYS_ADMIN means dropping caps, not granting them.
			if strings.HasPrefix(trimmed, "~") {
				continue
			}
			var found []string
			for _, tok := range strings.Fields(trimmed) {
				up := strings.ToUpper(tok)
				if dangerousCaps[up] {
					found = append(found, up)
				}
			}
			if len(found) > 0 {
				emit("SV002", "Service", entry.Line, fmt.Sprintf("%s= grants high-risk capability %s", key, strings.Join(found, ", ")))
			}
		}
	}
}

func checkServiceExecCommands(u *parser.Unit, emit func(string, string, int, string)) {
	execKeys := []string{"ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecCondition"}
	for _, key := range execKeys {
		for _, entry := range u.Entries("Service", key) {
			val := strings.TrimSpace(entry.Value)
			if val == "" {
				continue
			}
			if pipeShellPattern.MatchString(val) {
				emit("SV003", "Service", entry.Line, fmt.Sprintf("%s= pipes remote content directly into a shell", key))
				continue
			}
			cmd := firstExecToken(val)
			cleanCmd := stripExecPrefixes(cmd)
			if cleanCmd == "" {
				continue
			}
			if strings.HasPrefix(cleanCmd, "/tmp/") || strings.HasPrefix(cleanCmd, "/var/tmp/") || strings.HasPrefix(cleanCmd, "/dev/shm/") || tmpExecPattern.MatchString(val) {
				emit("SV003", "Service", entry.Line, fmt.Sprintf("%s= executes or references a world-writable temp path (%q)", key, cleanCmd))
				continue
			}
			if !strings.HasPrefix(cleanCmd, "/") && !strings.HasPrefix(cleanCmd, "%") {
				emit("SV003", "Service", entry.Line, fmt.Sprintf("%s= uses non-absolute executable path %q", key, cleanCmd))
			}
		}
	}
}

func firstExecToken(val string) string {
	words := splitShellWords(val)
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// stripExecPrefixes removes valid systemd.service(5) command prefixes (-, @, +, !, !!, :).
func stripExecPrefixes(cmd string) string {
	for len(cmd) > 0 {
		switch cmd[0] {
		case '-', '@', '+', '!', ':':
			cmd = cmd[1:]
		default:
			return cmd
		}
	}
	return cmd
}

func checkServiceUser(u *parser.Unit, emit func(string, string, int, string)) {
	dynEntry, hasDyn := u.Last("Service", "DynamicUser")
	if hasDyn {
		if b, ok := parser.ParseBool(dynEntry.Value); ok && b {
			return
		}
	}
	userEntry, hasUser := u.Last("Service", "User")
	if !hasUser {
		emit("SV004", "Service", u.SectionLine("Service"), "Service does not set User= or DynamicUser=yes and will run as root")
		return
	}
	uv := strings.ToLower(strings.TrimSpace(userEntry.Value))
	if uv == "root" || uv == "0" {
		emit("SV004", "Service", userEntry.Line, fmt.Sprintf("Service explicitly runs as root (User=%s)", userEntry.Value))
	}
}

func checkServiceHardening(u *parser.Unit, emit func(string, string, int, string)) {
	secLine := u.SectionLine("Service")

	// SV005: NoNewPrivileges=yes
	if e, ok := u.Last("Service", "NoNewPrivileges"); !ok {
		emit("SV005", "Service", secLine, "Missing NoNewPrivileges=yes in [Service]")
	} else if b, valid := parser.ParseBool(e.Value); !valid || !b {
		emit("SV005", "Service", e.Line, fmt.Sprintf("NoNewPrivileges=%s disables privilege-escalation guard", e.Value))
	}

	// SV006: ProtectSystem=strict or full
	if e, ok := u.Last("Service", "ProtectSystem"); !ok {
		emit("SV006", "Service", secLine, "Missing ProtectSystem=strict (or full) in [Service]")
	} else {
		v := strings.ToLower(strings.TrimSpace(e.Value))
		if v == "no" || v == "false" || v == "0" || v == "off" {
			emit("SV006", "Service", e.Line, fmt.Sprintf("ProtectSystem=%s leaves OS filesystem writable", e.Value))
		}
	}

	// SV007: ProtectHome=yes / read-only / tmpfs
	if e, ok := u.Last("Service", "ProtectHome"); !ok {
		emit("SV007", "Service", secLine, "Missing ProtectHome=yes in [Service]")
	} else {
		v := strings.ToLower(strings.TrimSpace(e.Value))
		if v == "no" || v == "false" || v == "0" || v == "off" {
			emit("SV007", "Service", e.Line, fmt.Sprintf("ProtectHome=%s exposes /home and /root to the service", e.Value))
		}
	}

	// SV008: PrivateTmp=yes
	if e, ok := u.Last("Service", "PrivateTmp"); !ok {
		emit("SV008", "Service", secLine, "Missing PrivateTmp=yes in [Service]")
	} else if b, valid := parser.ParseBool(e.Value); !valid || !b {
		emit("SV008", "Service", e.Line, fmt.Sprintf("PrivateTmp=%s shares host /tmp with other services", e.Value))
	}

	// SV009: PrivateDevices=yes
	if e, ok := u.Last("Service", "PrivateDevices"); !ok {
		emit("SV009", "Service", secLine, "Missing PrivateDevices=yes in [Service]")
	} else if b, valid := parser.ParseBool(e.Value); !valid || !b {
		emit("SV009", "Service", e.Line, fmt.Sprintf("PrivateDevices=%s exposes host /dev device nodes", e.Value))
	}

	// SV010: Kernel & cgroup protections
	kernelKeys := []string{"ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups"}
	var missing []string
	line := secLine
	for _, k := range kernelKeys {
		e, ok := u.Last("Service", k)
		if !ok {
			missing = append(missing, k+"=yes")
			continue
		}
		if b, valid := parser.ParseBool(e.Value); !valid || !b {
			missing = append(missing, k+"=yes")
			line = e.Line
		}
	}
	if len(missing) > 0 {
		emit("SV010", "Service", line, fmt.Sprintf("Missing kernel isolation directives: %s", strings.Join(missing, ", ")))
	}
}

func checkDropInExplicitWeakening(u *parser.Unit, emit func(string, string, int, string)) {
	if e, ok := u.Last("Service", "User"); ok {
		uv := strings.ToLower(strings.TrimSpace(e.Value))
		if uv == "root" || uv == "0" {
			emit("SV004", "Service", e.Line, fmt.Sprintf("Drop-in override sets User=%s", e.Value))
		}
	}
	if e, ok := u.Last("Service", "NoNewPrivileges"); ok {
		if b, valid := parser.ParseBool(e.Value); valid && !b {
			emit("SV005", "Service", e.Line, fmt.Sprintf("Drop-in override disables NoNewPrivileges=%s", e.Value))
		}
	}
	if e, ok := u.Last("Service", "ProtectSystem"); ok {
		if b, valid := parser.ParseBool(e.Value); valid && !b {
			emit("SV006", "Service", e.Line, fmt.Sprintf("Drop-in override disables ProtectSystem=%s", e.Value))
		}
	}
	if e, ok := u.Last("Service", "ProtectHome"); ok {
		if b, valid := parser.ParseBool(e.Value); valid && !b {
			emit("SV007", "Service", e.Line, fmt.Sprintf("Drop-in override disables ProtectHome=%s", e.Value))
		}
	}
	checkKillAndStop(u, emit)
}

func checkServiceReliability(u *parser.Unit, emit func(string, string, int, string)) {
	secLine := u.SectionLine("Service")
	svcType := "simple"
	if e, ok := u.Last("Service", "Type"); ok {
		svcType = strings.ToLower(strings.TrimSpace(e.Value))
	}

	// SV011: Restart policy (skip oneshot services)
	if svcType != "oneshot" {
		restartEntry, hasRestart := u.Last("Service", "Restart")
		if !hasRestart {
			emit("SV011", "Service", secLine, "Long-running service is missing Restart= policy (e.g. Restart=on-failure)")
		} else {
			rv := strings.ToLower(strings.TrimSpace(restartEntry.Value))
			if rv == "no" {
				emit("SV011", "Service", restartEntry.Line, "Long-running service sets Restart=no and will not recover after crashes")
			} else if _, hasSec := u.Last("Service", "RestartSec"); !hasSec {
				emit("SV011", "Service", restartEntry.Line, fmt.Sprintf("Restart=%s is set without RestartSec= (defaults to 100ms, risking crash-loop storms)", restartEntry.Value))
			}
		}
	}

	// SV012: KillMode & TimeoutStopSec
	checkKillAndStop(u, emit)

	// SV014: Type=forking without PIDFile=
	if svcType == "forking" {
		if _, hasPID := u.Last("Service", "PIDFile"); !hasPID {
			line := secLine
			if e, ok := u.Last("Service", "Type"); ok {
				line = e.Line
			}
			emit("SV014", "Service", line, "Type=forking service does not specify PIDFile=, making main-process tracking unreliable")
		}
	}
}

func checkKillAndStop(u *parser.Unit, emit func(string, string, int, string)) {
	if e, ok := u.Last("Service", "KillMode"); ok {
		if strings.ToLower(strings.TrimSpace(e.Value)) == "none" {
			emit("SV012", "Service", e.Line, "KillMode=none leaves child processes orphaned when the service stops")
		}
	}
	if e, ok := u.Last("Service", "TimeoutStopSec"); ok {
		v := strings.ToLower(strings.TrimSpace(e.Value))
		if v == "0" || v == "infinity" || v == "0s" {
			emit("SV012", "Service", e.Line, fmt.Sprintf("TimeoutStopSec=%s disables stop timeout and can hang system shutdown indefinitely", e.Value))
		}
	}
}

func checkServiceResourceLimits(u *parser.Unit, emit func(string, string, int, string)) {
	_, hasMemMax := u.Last("Service", "MemoryMax")
	_, hasMemHigh := u.Last("Service", "MemoryHigh")
	_, hasTasksMax := u.Last("Service", "TasksMax")
	if !hasMemMax && !hasMemHigh && !hasTasksMax {
		emit("SV013", "Service", u.SectionLine("Service"), "Service defines neither MemoryMax=/MemoryHigh= nor TasksMax= resource limits")
	}
}

func checkTimerTraps(u *parser.Unit, isDropIn bool, emit func(string, string, int, string)) {
	if isDropIn {
		return
	}
	secLine := u.SectionLine("Timer")
	cal, hasCal := u.Last("Timer", "OnCalendar")
	monotonicKeys := []string{"OnBootSec", "OnActiveSec", "OnUnitActiveSec", "OnUnitInactiveSec", "OnStartupSec"}
	hasMonotonic := false
	for _, k := range monotonicKeys {
		if _, ok := u.Last("Timer", k); ok {
			hasMonotonic = true
			break
		}
	}
	if !hasCal && !hasMonotonic {
		emit("SV014", "Timer", secLine, "Timer unit has no OnCalendar= or On*Sec= trigger and will never fire")
		return
	}
	if hasCal {
		if e, ok := u.Last("Timer", "Persistent"); !ok {
			emit("SV014", "Timer", cal.Line, "Calendar timer does not set Persistent=yes (scheduled runs missed during downtime will be skipped)")
		} else if b, valid := parser.ParseBool(e.Value); valid && !b {
			emit("SV014", "Timer", e.Line, "Calendar timer sets Persistent=no (scheduled runs missed during downtime will be skipped)")
		}
	}
}

func checkSocketTraps(u *parser.Unit, emit func(string, string, int, string)) {
	for _, key := range []string{"SocketMode", "DirectoryMode"} {
		e, ok := u.Last("Socket", key)
		if !ok {
			continue
		}
		mode, err := strconv.ParseUint(strings.TrimSpace(e.Value), 8, 32)
		if err != nil {
			continue
		}
		// World-writable (other write bit 0002)
		if mode&0o002 != 0 {
			emit("SV014", "Socket", e.Line, fmt.Sprintf("%s=%s grants world-writable permissions on the socket", key, e.Value))
		}
	}
}

func computeUnitScore(file, kind string, findings []Finding) UnitScore {
	score := 100
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			score -= 25
		case SeverityHigh:
			score -= 15
		case SeverityMedium:
			score -= 8
		case SeverityLow:
			score -= 4
		}
	}
	if score < 0 {
		score = 0
	}
	exposure := "SAFE"
	switch {
	case score < 40:
		exposure = "UNSAFE"
	case score < 65:
		exposure = "EXPOSED"
	case score < 85:
		exposure = "MEDIUM"
	}
	return UnitScore{
		File:     file,
		Kind:     kind,
		Score:    score,
		Exposure: exposure,
		Findings: len(findings),
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}

// splitShellWords splits a systemd directive value respecting single and double quotes.
func splitShellWords(s string) []string {
	var words []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if (c == ' ' || c == '\t') && !inSingle && !inDouble {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return words
}
