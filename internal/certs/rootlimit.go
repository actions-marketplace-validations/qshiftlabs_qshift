package certs

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

// ChromeRootLimitRule is the finding id for a chain whose root Chrome trusts only up to a date
const ChromeRootLimitRule = "cert-chrome-root-limit"

// embedded SCT list, RFC 6962 section 3.3
var sctListOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// EarliestSCT is the earliest timestamp of the SCTs embedded in c or sent in the TLS handshake, zero when there is none
func EarliestSCT(c *x509.Certificate, tlsSCTs [][]byte) time.Time {
	scts := tlsSCTs
	for _, e := range c.Extensions {
		if !e.Id.Equal(sctListOID) {
			continue
		}
		var list []byte
		if _, err := asn1.Unmarshal(e.Value, &list); err != nil || len(list) < 2 {
			continue
		}
		rest := list[2:]
		for len(rest) >= 2 {
			n := int(binary.BigEndian.Uint16(rest))
			if len(rest) < 2+n {
				break
			}
			scts = append(scts, rest[2:2+n])
			rest = rest[2+n:]
		}
	}
	var first time.Time
	for _, s := range scts {
		//version 1 byte (v1 = 0), log id 32 bytes, then the timestamp in milliseconds
		if len(s) < 41 || s[0] != 0 {
			continue
		}
		t := time.UnixMilli(int64(binary.BigEndian.Uint64(s[33:41]))).UTC()
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	return first
}

// ChromeRootLimit reports a publicly trusted chain whose root Chrome 153 and later trust only for
// certificates with an SCT on or before a date. chains are all verified paths of one server certificate:
// when one of them reaches a Chrome trust anchor without a limit, Chrome can take that path and nothing
// is reported; paths that reach no Chrome anchor are left out.
func ChromeRootLimit(chains [][]*x509.Certificate, tlsSCTs [][]byte, loc model.Location, now time.Time) []model.Finding {
	if len(chains) == 0 || len(chains[0]) == 0 {
		return nil
	}
	//Chrome ends a path at the first certificate that is one of its trust anchors
	var best chromeRootLimit
	found := false
	for _, ch := range chains {
		for _, c := range ch[1:] {
			sum := sha256.Sum256(c.Raw)
			l, ok := chromeRootStore[hex.EncodeToString(sum[:])]
			if !ok {
				continue
			}
			if l.sctNotAfter == 0 {
				return nil
			}
			if l.sctNotAfter > best.sctNotAfter {
				best = l
			}
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	leaf := chains[0][0]
	first := EarliestSCT(leaf, tlsSCTs)
	if first.IsZero() {
		return nil
	}
	limit := time.Unix(best.sctNotAfter, 0).UTC()
	day := limit.Format("2006-01-02")
	in := Describe(leaf)
	f := certFinding(loc)
	f.RuleID, f.Algorithm, f.Cert = ChromeRootLimitRule, in.KeyAlg, &in
	f.Snippet = "server certificate: " + in.Subject + ", root: " + best.name
	trusts := "The certificate chains to the root " + best.name + ", which Chrome (153 and later) trusts only for certificates logged in Certificate Transparency on or before " + day
	switch {
	case first.After(limit):
		f.Level = model.LevelHigh
		f.Description = trusts + ". This certificate was first logged on " + first.Format("2006-01-02") + ", so Chrome refuses it"
		f.Fix = "Get a new certificate from a chain to a root Chrome trusts without a date limit (ask your CA for its current root) and install it with its full chain."
	case !limit.After(now):
		f.Level = model.LevelInfo
		f.Description = trusts + ". This certificate was logged before that and works until it ends on " + leaf.NotAfter.Format("2006-01-02") + ", but a renewal from the same root will be refused"
		f.Fix = "Make sure the renewal comes from a chain to a newer root of your CA, and check the chain of the new certificate before " + leaf.NotAfter.Format("2006-01-02") + "."
	default:
		f.Level = model.LevelInfo
		f.Description = trusts + ". Certificates issued after that date need a chain to another root"
		f.Fix = "Check that your CA issues your renewals from a newer root after " + day + "; most CAs switch by themselves, a pinned chain or an old ACME setting may not."
	}
	return []model.Finding{f}
}
