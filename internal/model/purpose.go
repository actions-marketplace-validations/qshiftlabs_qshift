package model

import (
	"fmt"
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

// SplitText says in which order to replace the quantum-vulnerable findings (ScanResult.PurposeSplit);
// parts that are 0 are left out, "" when all are 0
func SplitText(keyExchange, either, signatures int) string {
	var parts []string
	if keyExchange > 0 {
		parts = append(parts, fmt.Sprintf("%d %s data in transit (key exchange or encryption): fix first, data recorded today can be decrypted later", keyExchange, verb(keyExchange, "protects", "protect")))
	}
	if either > 0 {
		parts = append(parts, fmt.Sprintf("%d %s RSA, ECC or DH that may be key exchange or a signature: check how the code uses %s, and treat %s as key exchange when unsure", either, verb(either, "is", "are"), verb(either, "it", "them"), verb(either, "it", "them")))
	}
	if signatures > 0 {
		parts = append(parts, fmt.Sprintf("%d only %s: can follow", signatures, verb(signatures, "signs", "sign")))
	}
	return strings.Join(parts, "; ")
}

func verb(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// OrderRank orders quantum-vulnerable findings for replacing: certainly key exchange or encryption
// first (0), then uses that may be either (1), then signatures (2); other levels are 0
func (f Finding) OrderRank() int {
	switch {
	case f.Level != LevelCritical || f.Waits():
		return 0
	case !f.InTransit():
		return 2
	case PurposeOf(f.Primitive) == PurposeEither:
		return 1
	}
	return 0
}
