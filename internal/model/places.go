package model

import (
	"sort"
	"strconv"
	"strings"
)

// Place is one place a fix is made: a function for source findings, a config file, a server, or the line
// of a dependency or certificate. Ten findings in one helper function are one change.
type Place struct {
	Path     string `json:"path,omitempty"`
	Function string `json:"function,omitempty"`
	// Line is the first finding's line; 0 for a config file, which is one place as a whole
	Line     int    `json:"line,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Findings int    `json:"findings"`
}

// PlaceKey says where the finding is changed (see Place)
func (f Finding) PlaceKey() string {
	l := f.Location
	switch {
	case l.Endpoint != "":
		return "e\x00" + l.Endpoint
	case f.Kind == KindSource && f.Function != "":
		return "f\x00" + l.Path + "\x00" + f.Function
	case f.wholeFile():
		return "c\x00" + l.Path
	}
	return "l\x00" + l.Path + "\x00" + strconv.Itoa(l.Line)
}

// wholeFile reports a finding whose file is changed as one: a config file, or a key generation command
// outside any function of a script (ten openssl lines of one certificate script are one script to change)
func (f Finding) wholeFile() bool {
	return f.Kind == KindConfig || (f.Function == "" && strings.HasPrefix(f.RuleID, "shell-"))
}

// ToFix reports a finding that needs work: quantum-vulnerable, weak today or below the profile, not
// suppressed and not waiting on others
func (f Finding) ToFix() bool {
	return !f.Suppressed && !f.Waits() && (f.Level == LevelCritical || f.Level == LevelHigh || f.Level == LevelMedium)
}

// Places groups the findings that need work (Finding.ToFix) by where they are changed, the place with the
// most findings first, then in file order
func (r *ScanResult) Places() []Place {
	return PlacesOf(r.Findings)
}

// PlacesOf is Places for a list of findings
func PlacesOf(fs []Finding) []Place {
	at := map[string]int{}
	var out []Place
	for _, f := range fs {
		if !f.ToFix() {
			continue
		}
		k := f.PlaceKey()
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			p := Place{Path: f.Location.Path, Endpoint: f.Location.Endpoint, Line: f.Location.Line}
			if f.Kind == KindSource {
				p.Function = f.Function
			}
			if f.wholeFile() && f.Location.Endpoint == "" {
				p.Line = 0
			}
			out = append(out, p)
		}
		out[i].Findings++
		if f.Location.Line > 0 && (out[i].Line == 0 || f.Location.Line < out[i].Line) && !(f.wholeFile() && f.Location.Endpoint == "") {
			out[i].Line = f.Location.Line
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Findings > out[j].Findings })
	return out
}

// Label names the place: "util/tls/tls.go generate", a config file, a server, or a path and line
func (p Place) Label() string {
	switch {
	case p.Endpoint != "":
		return p.Endpoint
	case p.Function != "":
		return p.Path + " " + p.Function
	case p.Line > 0:
		return p.Path + ":" + strconv.Itoa(p.Line)
	}
	return p.Path
}

// PlacesText is the report line "9 findings in 3 places", "" when nothing needs work
func PlacesText(ps []Place) string {
	n := 0
	for _, p := range ps {
		n += p.Findings
	}
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n) + " " + plural(n, "finding", "findings") + " in " + strconv.Itoa(len(ps)) + " " + plural(len(ps), "place", "places") + " (each one a function, config file, dependency or server)"
}

// maxBigPlaces bounds the "most findings" list of the reports
const maxBigPlaces = 5

// BigPlaces are the places with more than one finding, most first, at most maxBigPlaces
func BigPlaces(ps []Place) []Place {
	var out []Place
	for _, p := range ps {
		if p.Findings > 1 && len(out) < maxBigPlaces {
			out = append(out, p)
		}
	}
	return out
}
