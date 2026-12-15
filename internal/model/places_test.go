package model

import "testing"

func TestPlaces(t *testing.T) {
	src := func(path string, line int, fn string, lvl Level) Finding {
		return Finding{Kind: KindSource, Location: Location{Path: path, Line: line}, Function: fn, Level: lvl}
	}
	fs := []Finding{
		src("tls.go", 302, "generate", LevelCritical),
		src("tls.go", 304, "generate", LevelCritical),
		src("tls.go", 306, "generate", LevelHigh),
		src("tls.go", 400, "other", LevelCritical),
		src("x.py", 9, "", LevelCritical),
		src("x.py", 12, "", LevelCritical),
		src("x.py", 20, "ready", LevelOK),
		{Kind: KindConfig, Location: Location{Path: "nginx.conf", Line: 3}, Level: LevelHigh},
		{Kind: KindConfig, Location: Location{Path: "nginx.conf", Line: 8}, Level: LevelMedium},
		{Kind: KindSource, Location: Location{Path: "y.go", Line: 1}, Function: "f", Level: LevelCritical, Suppressed: true},
		{Kind: KindCertificate, Location: Location{Path: "c.pem"}, Level: LevelCritical, WaitingOn: "public CAs"},
		{Kind: KindEndpoint, Location: Location{Endpoint: "tls://a:443"}, Level: LevelHigh},
		{Kind: KindEndpoint, Location: Location{Endpoint: "tls://a:443"}, Level: LevelMedium},
		//key generation lines of one certificate script are one script to change; inside a function, the function
		{Kind: KindSource, RuleID: "shell-openssl-rsa", Location: Location{Path: "gen.sh", Line: 4}, Level: LevelCritical},
		{Kind: KindSource, RuleID: "shell-openssl-ec", Location: Location{Path: "gen.sh", Line: 9}, Level: LevelCritical},
		{Kind: KindSource, RuleID: "shell-openssl-rsa", Location: Location{Path: "gen.sh", Line: 30}, Function: "issue", Level: LevelCritical},
	}
	ps := PlacesOf(fs)
	want := []string{"tls.go generate", "nginx.conf", "tls://a:443", "gen.sh", "tls.go other", "x.py:9", "x.py:12", "gen.sh issue"}
	if len(ps) != len(want) {
		t.Fatalf("got %d places %+v, want %d", len(ps), ps, len(want))
	}
	for i, w := range want {
		if ps[i].Label() != w {
			t.Errorf("place %d: got %q, want %q", i, ps[i].Label(), w)
		}
	}
	if ps[0].Findings != 3 || ps[0].Line != 302 {
		t.Errorf("generate: %+v", ps[0])
	}
	if got := PlacesText(ps); got != "13 findings in 8 places (each one a function, config file, dependency or server)" {
		t.Errorf("text: %q", got)
	}
	if big := BigPlaces(ps); len(big) != 4 {
		t.Errorf("big places: %+v", big)
	}
	if PlacesText(nil) != "" {
		t.Error("no places should give no text")
	}
}
