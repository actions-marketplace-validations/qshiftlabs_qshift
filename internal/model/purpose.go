package model

import (
	"regexp"
	"strings"
)

// Purposes of a public-key use.
const (
	PurposeKeyExchange = "key exchange"
	PurposeSignature   = "signature"
	PurposeEither      = "key exchange or signature"
)

// PurposeOf names what a public-key primitive is used for; "" for ciphers, hashes and the rest.
func PurposeOf(primitive string) string {
	kx := strings.Contains(primitive, "key-agree") || strings.Contains(primitive, "kem")
	sig := strings.Contains(primitive, "signature")
	switch {
	case kx && sig:
		return PurposeEither
	case kx:
		return PurposeKeyExchange
	case sig:
		return PurposeSignature
	}
	return ""
}

// PurposeNote says what the purpose means for a quantum-vulnerable use.
func PurposeNote(purpose string) string {
	switch purpose {
	case PurposeKeyExchange:
		return "data recorded today can be decrypted once a quantum computer exists: change these first"
	case PurposeSignature:
		return "can be forged only once a quantum computer exists; recorded data stays safe"
	case PurposeEither:
		return "used for key exchange, data recorded today can be decrypted later: check how the code uses it"
	}
	return ""
}

// SetPurposes fills Purpose of every finding from its primitive.
func SetPurposes(fs []Finding) {
	for i := range fs {
		if fs[i].Purpose == "" {
			fs[i].Purpose = PurposeOf(fs[i].Primitive)
		}
	}
}

// InTransit reports a quantum-vulnerable finding that protects data in transit (key exchange or
// encryption): traffic recorded today can be decrypted later, so it comes before signatures. Same
// rule as priorityOf of the website.
func (f Finding) InTransit() bool {
	if f.Level != LevelCritical || f.Waits() {
		return false
	}
	if kexRule.MatchString(f.RuleID) {
		return true
	}
	if sigRule.MatchString(f.RuleID) {
		return false
	}
	p := f.Primitive
	return strings.Contains(p, "key-agree") || strings.Contains(p, "kem") || p == "protocol" || strings.Contains(p, "cipher")
}

var (
	kexRule = regexp.MustCompile(`kex|kem`)
	sigRule = regexp.MustCompile(`^cert-|hostkey|-sig`)
)
