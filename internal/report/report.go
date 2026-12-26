package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/zhaizhoux/systemdvet/internal/analyzer"
)

// WriteTable renders a human-readable report with per-unit hardening scores and findings.
func WriteTable(w io.Writer, res analyzer.Result) error {
	if res.FilesScanned == 0 {
		_, err := fmt.Fprintln(w, "No systemd unit files found.")
		return err
	}

	if len(res.Findings) == 0 {
		for _, sc := range res.Scores {
			if _, err := fmt.Fprintf(w, "PASS  %s (%s) — score %d/100 [%s]\n", sc.File, sc.Kind, sc.Score, sc.Exposure); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintf(w, "\nScanned %d unit file(s): 0 issues found.\n", res.FilesScanned)
		return err
	}

	for _, sc := range res.Scores {
		if _, err := fmt.Fprintf(w, "UNIT  %s (%s) — hardening score %d/100 [%s] (%d issue(s))\n",
			sc.File, sc.Kind, sc.Score, sc.Exposure, sc.Findings); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	for _, f := range res.Findings {
		sev := strings.ToUpper(string(f.Severity))
		if _, err := fmt.Fprintf(w, "%-8s %-5s %s:%d  %s\n", sev, f.RuleID, f.File, f.Line, f.Message); err != nil {
			return err
		}
		if f.Fix != "" {
			if _, err := fmt.Fprintf(w, "         fix: %s\n", f.Fix); err != nil {
				return err
			}
		}
	}

	sum := res.Summarize()
	_, err := fmt.Fprintf(w, "\nSummary: %d file(s) scanned, %d issue(s) (critical=%d high=%d medium=%d low=%d)\n",
		res.FilesScanned, sum.Total, sum.Critical, sum.High, sum.Medium, sum.Low)
	return err
}

// JSONReport is the structured JSON output envelope.
type JSONReport struct {
	FilesScanned int                  `json:"files_scanned"`
	Summary      analyzer.Summary     `json:"summary"`
	Scores       []analyzer.UnitScore `json:"scores"`
	Findings     []analyzer.Finding   `json:"findings"`
}

// WriteJSON renders results as formatted JSON.
func WriteJSON(w io.Writer, res analyzer.Result) error {
	findings := res.Findings
	if findings == nil {
		findings = []analyzer.Finding{}
	}
	scores := res.Scores
	if scores == nil {
		scores = []analyzer.UnitScore{}
	}
	env := JSONReport{
		FilesScanned: res.FilesScanned,
		Summary:      res.Summarize(),
		Scores:       scores,
		Findings:     findings,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(env)
}

// WriteSARIF renders results as SARIF 2.1.0 for GitHub Code Scanning and CI integrations.
func WriteSARIF(w io.Writer, res analyzer.Result, version string) error {
	type sarifMessage struct {
		Text string `json:"text"`
	}
	type sarifRuleProps struct {
		Category string   `json:"category,omitempty"`
		Tags     []string `json:"tags,omitempty"`
	}
	type sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription sarifMessage   `json:"shortDescription"`
		FullDescription  sarifMessage   `json:"fullDescription"`
		Help             sarifMessage   `json:"help"`
		Properties       sarifRuleProps `json:"properties,omitempty"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine"`
	}
	type sarifArtifactLocation struct {
		URI string `json:"uri"`
	}
	type sarifPhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
		Region           sarifRegion           `json:"region"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifMessage    `json:"message"`
		Locations []sarifLocation `json:"locations"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifLog struct {
		Version string     `json:"version"`
		Schema  string     `json:"$schema"`
		Runs    []sarifRun `json:"runs"`
	}

	rules := make([]sarifRule, 0, len(analyzer.Rules))
	for _, r := range analyzer.Rules {
		tags := []string{"security", "systemd", r.Category}
		if r.CWE != "" {
			tags = append(tags, r.CWE)
		}
		rules = append(rules, sarifRule{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: sarifMessage{Text: r.Title},
			FullDescription:  sarifMessage{Text: r.Description},
			Help:             sarifMessage{Text: r.Fix},
			Properties: sarifRuleProps{
				Category: r.Category,
				Tags:     tags,
			},
		})
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		level := "warning"
		switch f.Severity {
		case analyzer.SeverityCritical, analyzer.SeverityHigh:
			level = "error"
		case analyzer.SeverityLow:
			level = "note"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMessage{Text: f.Message},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.File},
						Region:           sarifRegion{StartLine: line},
					},
				},
			},
		})
	}

	doc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "systemdvet",
						Version:        version,
						InformationURI: "https://github.com/zhaizhoux/systemdvet",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
