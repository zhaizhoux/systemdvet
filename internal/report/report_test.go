package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/systemdvet/internal/analyzer"
)

func TestReportFormats(t *testing.T) {
	unit := `
[Service]
User=root
ExecStart=/usr/bin/app
`
	res := analyzer.AnalyzeContent("demo.service", unit, analyzer.Options{})

	var tableBuf bytes.Buffer
	if err := WriteTable(&tableBuf, res); err != nil {
		t.Fatalf("WriteTable failed: %v", err)
	}
	if !strings.Contains(tableBuf.String(), "SV004") || !strings.Contains(tableBuf.String(), "hardening score") {
		t.Fatalf("unexpected table output:\n%s", tableBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, res); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	var parsed JSONReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed.FilesScanned != 1 || parsed.Summary.Total == 0 {
		t.Fatalf("unexpected JSON summary: %+v", parsed)
	}

	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, res, "0.1.0"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
}
