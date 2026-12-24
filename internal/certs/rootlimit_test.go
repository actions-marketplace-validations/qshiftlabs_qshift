package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

// sct is a v1 SCT with the given time and an empty signature
func sct(at time.Time) []byte {
	b := make([]byte, 41)
	binary.BigEndian.PutUint64(b[33:], uint64(at.UnixMilli()))
	return append(b, 0, 0, 4, 3, 0, 0)
}

// leafWithSCTs is a server certificate signed by root with the SCTs embedded
func leafWithSCTs(t *testing.T, root *x509.Certificate, rootKey *ecdsa.PrivateKey, notAfter time.Time, scts ...[]byte) *x509.Certificate {
	t.Helper()
	var list []byte
	for _, s := range scts {
		list = binary.BigEndian.AppendUint16(list, uint16(len(s)))
		list = append(list, s...)
	}
	list = append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
	val, err := asn1.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		Subject:         pkix.Name{CommonName: "www.example.org"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        notAfter,
		ExtraExtensions: []pkix.Extension{{Id: sctListOID, Value: val}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, k.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestChromeRootLimit(t *testing.T) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 3650), KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, rootKey.Public(), rootKey)
	root, _ := x509.ParseCertificate(der)
	other, _ := x509.ParseCertificate(der[:len(der):len(der)])
	other.Raw = append([]byte{}, der...)
	other.Raw[len(other.Raw)-1] ^= 1

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	limit := time.Date(2026, 9, 30, 23, 59, 59, 0, time.UTC)
	sum := sha256.Sum256(root.Raw)
	key := hex.EncodeToString(sum[:])
	chromeRootStore[key] = chromeRootLimit{limit.Unix(), "Test Root"}
	defer delete(chromeRootStore, key)
	osum := sha256.Sum256(other.Raw)
	okey := hex.EncodeToString(osum[:])
	chromeRootStore[okey] = chromeRootLimit{0, "Other Root"}
	defer delete(chromeRootStore, okey)

	year := now.AddDate(1, 0, 0)
	cases := []struct {
		name  string
		scts  [][]byte
		tls   [][]byte
		now   time.Time
		level model.Level
		text  string
	}{
		{"logged after the limit", [][]byte{sct(limit.Add(time.Hour)), sct(limit.Add(2 * time.Hour))}, nil, now, model.LevelHigh, "first logged on 2026-10-01, so Chrome refuses it"},
		{"one sct before the limit is enough", [][]byte{sct(limit.Add(time.Hour)), sct(limit.Add(-time.Hour))}, nil, now, model.LevelInfo, "a renewal from the same root will be refused"},
		{"sct in the handshake", [][]byte{sct(limit.Add(time.Hour))}, [][]byte{sct(limit.Add(-24 * time.Hour))}, now, model.LevelInfo, "works until it ends"},
		{"last second still counts", [][]byte{sct(limit)}, nil, now, model.LevelInfo, "logged before that"},
		{"limit still ahead", [][]byte{sct(limit.AddDate(0, -2, 0))}, nil, limit.AddDate(0, -1, 0), model.LevelInfo, "issued after that date need a chain to another root"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			leaf := leafWithSCTs(t, root, rootKey, year, c.scts...)
			fs := ChromeRootLimit([][]*x509.Certificate{{leaf, root}}, c.tls, model.Location{}, c.now)
			if len(fs) != 1 || fs[0].RuleID != ChromeRootLimitRule || fs[0].Level != c.level || !strings.Contains(fs[0].Description, c.text) || !strings.Contains(fs[0].Description, "2026-09-30") {
				t.Fatalf("got %+v", fs)
			}
		})
	}

	leaf := leafWithSCTs(t, root, rootKey, year, sct(limit.Add(time.Hour)))
	if fs := ChromeRootLimit([][]*x509.Certificate{{leaf, root}, {leaf, other}}, nil, model.Location{}, now); len(fs) != 0 {
		t.Errorf("a second path to a root without a limit should pass, got %+v", fs)
	}
	if fs := ChromeRootLimit([][]*x509.Certificate{{leafWithSCTs(t, root, rootKey, year), root}}, nil, model.Location{}, now); len(fs) != 0 {
		t.Errorf("no SCT, no finding, got %+v", fs)
	}
	if fs := ChromeRootLimit([][]*x509.Certificate{{leaf, other}}, nil, model.Location{}, now); len(fs) != 0 {
		t.Errorf("root without a limit, got %+v", fs)
	}
	delete(chromeRootStore, okey)
	if fs := ChromeRootLimit([][]*x509.Certificate{{leaf, root}, {leaf, other}}, nil, model.Location{}, now); len(fs) != 1 {
		t.Errorf("a path to a root Chrome does not have should be left out, got %+v", fs)
	}
	chromeRootStore[okey] = chromeRootLimit{0, "Newer Root"}
	if fs := ChromeRootLimit([][]*x509.Certificate{{leaf, other, root}}, nil, model.Location{}, now); len(fs) != 0 {
		t.Errorf("a newer anchor in the middle of the path ends it there, got %+v", fs)
	}
}

func TestChromeRootLimitsTable(t *testing.T) {
	limited := 0
	for h, l := range chromeRootStore {
		if len(h) != 64 || l.name == "" || l.sctNotAfter != 0 && l.sctNotAfter < time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix() {
			t.Errorf("bad row %s %+v", h, l)
		}
		if l.sctNotAfter != 0 {
			limited++
		}
	}
	if len(chromeRootStore) != 95 || limited != 44 {
		t.Errorf("table has %d anchors, %d with a date limit; root store file version %d has 95 and 44", len(chromeRootStore), limited, ChromeRootStoreVersion)
	}
}

func TestFileFindingsRootCopy(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Copied Root"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 3650), KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	c, _ := x509.ParseCertificate(der)
	loc := model.Location{Path: "certs/roots.pem", Line: 1}
	keyFinding := func(fs []model.Finding) model.Finding {
		for _, f := range fs {
			if f.RuleID == "cert-key-ecc" {
				return f
			}
		}
		t.Fatalf("no cert-key-ecc in %+v", fs)
		return model.Finding{}
	}
	//not in the root store: an own CA, graded as before
	if f := keyFinding(FileFindings(c, loc, "certificate", time.Now())); f.WaitingOn != "" || IsChromeRoot(c) {
		t.Errorf("own CA waits: %+v", f)
	}
	sum := sha256.Sum256(c.Raw)
	k := hex.EncodeToString(sum[:])
	chromeRootStore[k] = chromeRootLimit{0, "Copied Root"}
	defer delete(chromeRootStore, k)
	if f := keyFinding(FileFindings(c, loc, "certificate", time.Now())); f.WaitingOn != WaitPublicCA || f.Fix != RootCopyFix || !f.Waits() {
		t.Errorf("root copy: %+v", f)
	}
	if f := keyFinding(Findings(c, loc, "certificate", time.Now())); f.WaitingOn != "" {
		t.Errorf("Findings changed: %+v", f)
	}
}
