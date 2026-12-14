package model

import (
	"strings"
	"testing"
)

func TestPurposeOf(t *testing.T) {
	for prim, want := range map[string]string{
		"key-agreement": PurposeKeyExchange, "key-agree": PurposeKeyExchange, "kem": PurposeKeyExchange, "signature": PurposeSignature,
		"signature-or-key-agreement": PurposeEither, "kem-or-signature": PurposeEither, "signature-or-kem": PurposeEither,
		"hash": "", "cipher": "", "protocol": "", "": "",
	} {
		if got := PurposeOf(prim); got != want {
			t.Errorf("%s: %q, want %q", prim, got, want)
		}
		if want != "" && PurposeNote(want) == "" {
			t.Errorf("no note for %s", want)
		}
	}
}

func TestInTransit(t *testing.T) {
	for _, c := range []struct {
		f    Finding
		want bool
	}{
		{Finding{RuleID: "go-ecdh", Level: LevelCritical, Primitive: "key-agreement"}, true},
		{Finding{RuleID: "tls-kex-classic", Level: LevelCritical, Primitive: "protocol"}, true},
		{Finding{RuleID: "py-rsa", Level: LevelCritical, Primitive: "signature-or-key-agree"}, true},
		{Finding{RuleID: "js-rsa", Level: LevelCritical, Primitive: "key-agreement-or-signature"}, true},
		{Finding{RuleID: "go-ecdsa", Level: LevelCritical, Primitive: "signature"}, false},
		{Finding{RuleID: "cert-rsa", Level: LevelCritical, Primitive: "kem-or-signature"}, false},
		{Finding{RuleID: "ssh-hostkey-rsa", Level: LevelCritical, Primitive: "signature-or-kem"}, false},
		{Finding{RuleID: "go-ecdh", Level: LevelHigh, Primitive: "key-agreement"}, false},
		{Finding{RuleID: "cert-ca", Level: LevelCritical, Primitive: "key-agreement", WaitingOn: "public CAs"}, false},
	} {
		if got := c.f.InTransit(); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.f.RuleID, c.f.Primitive, got, c.want)
		}
	}
}

func TestPurposeSplit(t *testing.T) {
	crit := func(rule, prim string) Finding {
		return Finding{RuleID: rule, Level: LevelCritical, Primitive: prim}
	}
	r := &ScanResult{Findings: []Finding{
		crit("go-ecdh", "key-agreement"),
		crit("c-openssl-tls12-cap", "protocol"),
		crit("c-openssl-rsa", "signature-or-kem"),
		crit("go-ecdsa", "signature"),
		crit("cert-key-rsa", "signature"),
		crit("cert-rsa", "kem-or-signature"),
		{RuleID: "go-ecdh", Level: LevelCritical, Primitive: "key-agreement", Suppressed: true},
		{RuleID: "cert-ca", Level: LevelCritical, Primitive: "signature", WaitingOn: "public CAs"},
		{RuleID: "py-md5", Level: LevelHigh, Primitive: "hash"},
	}}
	k, e, s := r.PurposeSplit()
	if k != 2 || e != 1 || s != 3 {
		t.Fatalf("split %d %d %d, want 2 1 3", k, e, s)
	}
	//the order rank follows the same split, and other levels are not ranked
	want := []int{0, 0, 1, 2, 2, 2}
	for i, f := range r.Findings[:6] {
		if got := f.OrderRank(); got != want[i] {
			t.Errorf("%s: rank %d, want %d", f.RuleID, got, want[i])
		}
	}
	if r.Findings[8].OrderRank() != 0 {
		t.Error("weak-today finding ranked")
	}
}

func TestSplitText(t *testing.T) {
	if SplitText(0, 0, 0) != "" {
		t.Error("text for nothing")
	}
	many := SplitText(2, 3, 4)
	for _, w := range []string{"2 protect data in transit", "3 are RSA, ECC or DH that may be key exchange or a signature: check how the code uses them, and treat them", "4 only sign: can follow"} {
		if !strings.Contains(many, w) {
			t.Errorf("%q misses %q", many, w)
		}
	}
	one := SplitText(1, 1, 1)
	for _, w := range []string{"1 protects data", "1 is RSA, ECC or DH", "uses it, and treat it", "1 only signs"} {
		if !strings.Contains(one, w) {
			t.Errorf("%q misses %q", one, w)
		}
	}
	if got := SplitText(0, 0, 5); got != "5 only sign: can follow" {
		t.Errorf("signatures only: %q", got)
	}
}
