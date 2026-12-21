package source

import (
	"testing"
	"testing/fstest"

	"github.com/qshiftlabs/qshift/internal/rules"
	rulefiles "github.com/qshiftlabs/qshift/rules"
)

func TestBuiltinRuleExamples(t *testing.T) {
	rs, err := rules.Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rs {
		res := CheckExamples(r)
		if res == nil {
			continue
		}
		n++
		for _, f := range res.Failures {
			t.Errorf("%s (%s): %s", r.ID, r.Source, f)
		}
	}
	if n == 0 {
		t.Error("no built-in rule has examples")
	}
}

func TestCheckExamples(t *testing.T) {
	body := `id: x
language: python
match: {library: acme, calls: [acme.new_rsa]}
finding: {algorithm: RSA, level: critical}
examples:
  finds:
    - "import acme\nk = acme.new_rsa()\n"
    - "import acme\nk = acme.new_mldsa()\n"
  skips:
    - "import acme\n# k = acme.new_rsa()\n"
    - "import acme\nk = new_rsa()\n"
`
	rs, err := rules.Load(fstest.MapFS{"r.yaml": {Data: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	res := CheckExamples(rs[0])
	//finds 2 gives nothing and skips 2 gives a finding (a bare new_rsa call after import acme)
	if res == nil || len(res.Failures) != 2 || res.Finds != 2 || res.Skips != 2 {
		t.Fatalf("result %+v", res)
	}
}
