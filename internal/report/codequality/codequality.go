// Package codequality writes findings as a GitLab Code Quality report, which GitLab shows in merge
// requests on every plan. Format: a JSON array of issues with check_name, description, fingerprint,
// severity and location (path, lines.begin).
package codequality

import (
	"encoding/json"
	"io"
	"strconv"

	"github.com/qshiftlabs/qshift/internal/baseline"
	"github.com/qshiftlabs/qshift/internal/model"
)

type issue struct {
	Type        string   `json:"type"`
	CheckName   string   `json:"check_name"`
	Description string   `json:"description"`
	Categories  []string `json:"categories"`
	Fingerprint string   `json:"fingerprint"`
	Severity    string   `json:"severity"`
	Location    location `json:"location"`
}

type location struct {
	Path  string `json:"path"`
	Lines lines  `json:"lines"`
}

type lines struct {
	Begin int `json:"begin"`
}

// Severity maps a level to a Code Quality severity
func Severity(l model.Level) string {
	switch l {
	case model.LevelCritical:
		return "critical"
	case model.LevelHigh:
		return "major"
	case model.LevelMedium:
		return "minor"
	default:
		return "info"
	}
}

// Write emits the findings in files that count: not at level ok and not suppressed. Server findings
// have no file and are left out. Fingerprints are the baseline ones, which do not move with line
// numbers, so GitLab tells new findings from old ones across commits. Paths get prefix in front,
// for a scan of a folder below the repository root.
func Write(w io.Writer, res *model.ScanResult, prefix string) error {
	out := []issue{}
	fps := baseline.Fingerprints(res.Findings)
	for i, f := range res.Findings {
		if f.Level == model.LevelOK || f.Suppressed || f.Location.Path == "" {
			continue
		}
		text := f.Algorithm
		if f.KeySize > 0 {
			text += " (" + strconv.Itoa(f.KeySize) + " bit)"
		}
		text += ": " + f.Description
		if f.Fix != "" {
			text += ". Fix: " + f.Fix
		}
		out = append(out, issue{
			Type:        "issue",
			CheckName:   "qshift/" + f.RuleID,
			Description: text,
			Categories:  []string{"Security"},
			Fingerprint: fps[i],
			Severity:    Severity(f.ReportLevel()),
			Location:    location{Path: prefix + f.Location.Path, Lines: lines{Begin: max(f.Location.Line, 1)}},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
