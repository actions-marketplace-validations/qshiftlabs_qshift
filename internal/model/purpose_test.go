package model

import "testing"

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
