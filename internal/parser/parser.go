package parser

import (
	"path/filepath"
	"strings"
)

// Entry represents a single Key=Value directive inside a systemd unit section.
type Entry struct {
	Section string
	Key     string
	Value   string
	Line    int
}

// Section represents a parsed [Section] block in a systemd unit file.
type Section struct {
	Name    string
	Line    int
	Entries []Entry
}

// Unit represents a parsed systemd unit file (.service, .timer, .socket, .mount, or drop-in .conf).
type Unit struct {
	Path     string
	Kind     string // service, timer, socket, mount, dropin, unknown
	Sections map[string]*Section
	Order    []string
}

// HasSection reports whether the unit defines the given section name (case-sensitive per systemd.syntax).
func (u *Unit) HasSection(name string) bool {
	_, ok := u.Sections[name]
	return ok
}

// SectionLine returns the 1-based line number of the section header, or 1 if absent.
func (u *Unit) SectionLine(name string) int {
	if s, ok := u.Sections[name]; ok && s.Line > 0 {
		return s.Line
	}
	return 1
}

// Entries returns all non-empty effective entries for section/key, respecting systemd's
// empty-assignment reset semantics (e.g. "ExecStart=" clears prior values).
func (u *Unit) Entries(section, key string) []Entry {
	s, ok := u.Sections[section]
	if !ok {
		return nil
	}
	var out []Entry
	for _, e := range s.Entries {
		if e.Key != key {
			continue
		}
		if strings.TrimSpace(e.Value) == "" {
			out = nil
			continue
		}
		out = append(out, e)
	}
	return out
}

// Last returns the last effective entry for section/key and true if present.
func (u *Unit) Last(section, key string) (Entry, bool) {
	entries := u.Entries(section, key)
	if len(entries) == 0 {
		return Entry{}, false
	}
	return entries[len(entries)-1], true
}

// AllEntries returns every entry in the given section in declaration order.
func (u *Unit) AllEntries(section string) []Entry {
	s, ok := u.Sections[section]
	if !ok {
		return nil
	}
	return s.Entries
}

// DetectKind infers the unit type from filename extension or parsed sections.
func DetectKind(path string, sections map[string]*Section) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".service":
		return "service"
	case ".timer":
		return "timer"
	case ".socket":
		return "socket"
	case ".mount":
		return "mount"
	case ".conf":
		return "dropin"
	}
	if _, ok := sections["Service"]; ok {
		return "service"
	}
	if _, ok := sections["Timer"]; ok {
		return "timer"
	}
	if _, ok := sections["Socket"]; ok {
		return "socket"
	}
	if _, ok := sections["Mount"]; ok {
		return "mount"
	}
	return "unknown"
}

// Parse parses systemd unit file text into a structured Unit with accurate 1-based line numbers.
// Supports # and ; comments, [Section] headers, and trailing backslash line continuations.
func Parse(path, content string) *Unit {
	u := &Unit{
		Path:     path,
		Sections: make(map[string]*Section),
	}

	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var currentSection string

	var buf strings.Builder
	bufStartLine := 0
	continuing := false

	flush := func() {
		if bufStartLine == 0 {
			return
		}
		stmt := strings.TrimSpace(buf.String())
		lineNo := bufStartLine
		buf.Reset()
		bufStartLine = 0
		continuing = false

		if stmt == "" {
			return
		}

		if strings.HasPrefix(stmt, "[") && strings.HasSuffix(stmt, "]") {
			name := strings.TrimSpace(stmt[1 : len(stmt)-1])
			if name == "" {
				return
			}
			currentSection = name
			if _, exists := u.Sections[name]; !exists {
				u.Sections[name] = &Section{Name: name, Line: lineNo}
				u.Order = append(u.Order, name)
			}
			return
		}

		if currentSection == "" {
			return
		}

		idx := strings.IndexByte(stmt, '=')
		if idx <= 0 {
			return
		}
		key := strings.TrimSpace(stmt[:idx])
		val := strings.TrimSpace(stmt[idx+1:])
		if key == "" {
			return
		}

		sec := u.Sections[currentSection]
		sec.Entries = append(sec.Entries, Entry{
			Section: currentSection,
			Key:     key,
			Value:   val,
			Line:    lineNo,
		})
	}

	for i, raw := range rawLines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)

		// Per systemd.syntax(7), comment lines inside continuations are ignored without ending continuation.
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			if !continuing {
				continue
			}
			// Blank line ends continuation; comment line inside continuation is skipped.
			if trimmed == "" {
				flush()
			}
			continue
		}

		if !continuing {
			bufStartLine = lineNo
		} else {
			buf.WriteByte(' ')
		}

		if strings.HasSuffix(trimmed, `\`) {
			buf.WriteString(strings.TrimSuffix(trimmed, `\`))
			continuing = true
		} else {
			buf.WriteString(trimmed)
			flush()
		}
	}
	flush()

	u.Kind = DetectKind(path, u.Sections)
	return u
}

// ParseBool parses systemd boolean values per systemd.syntax(7).
func ParseBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "yes", "y", "true", "t", "on":
		return true, true
	case "0", "no", "n", "false", "f", "off":
		return false, true
	default:
		return false, false
	}
}
