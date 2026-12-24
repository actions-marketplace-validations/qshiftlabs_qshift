package source

import (
	"bytes"
	"regexp"
	"strings"
)

// A crypto call often names its algorithm or key size through a constant set a few lines up
// (HASH_ALG = "sha1" ... hashlib.new(HASH_ALG)). Lines that use such a constant are matched a second
// time with the value put in its place.
var (
	//NAME = "sha1", private static final String NAME = "DSA";, const char *NAME = "SHA1";, NAME := 1024
	constDef = regexp.MustCompile(`^\s*(?:export\s+)?(?:(?:public|private|protected|internal|static|final|readonly|const|let|var|val|constexpr)\s+)*(?:[A-Za-z_][\w.<>\[\]]*[\s*]+)?\*?(?:const\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w.\[\]|]+\s*)?:?=\s*(?:(["'])([A-Za-z0-9/_.\-]{2,40})["']|(\d{3,5}))\s*;?\s*(?:(?://|#).*)?$`)
	//#define NAME "SHA1"
	constDefine = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)\s+(?:(["'])([A-Za-z0-9/_.\-]{2,40})["']|(\d{3,5}))\s*$`)
	//#define NAME EVP_sha1, a C name for another identifier (a digest getter, a hash type constant)
	constDefineIdent = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w{2,40})\s*(?://.*|/\*.*\*/\s*)?$`)
	//a setting read from the environment with a default: os.environ.get("X", "sha1"), process.env.X || "sha1"
	envDefault = []*regexp.Regexp{
		regexp.MustCompile(`(?:\bos\.environ\.get|\bos\.getenv|\bSystem\.getProperty|\bSystem\.getenv\(\)\.getOrDefault|\bENV\.fetch)\s*\(\s*["'][^"'\n]*["']\s*,\s*(["'])([A-Za-z0-9/_.\-]{2,40})["']\s*\)`),
		regexp.MustCompile(`\bprocess\.env(?:\.\w+|\[\s*["'][^"'\n]+["']\s*\])\s*(?:\|\||\?\?)\s*(["'])([A-Za-z0-9/_.\-]{2,40})["']`),
	}
	//a property of an object or dict literal: legacyPinBlock: "des-ede3-cbc", or "legacy": "md5",
	propDef = regexp.MustCompile(`^\s*(["']?)([A-Za-z_]\w*)(["']?)\s*:\s*(["'])([A-Za-z0-9/_.\-]{2,40})["']\s*,?\s*(?:(?://|#).*)?$`)
	//Python import aliases: from x import rsa as kp, import hashlib as hl
	pyImportAs = regexp.MustCompile(`^\s*(?:from\s+[\w.]+\s+)?import\s+\(?([^#]*?)\)?\s*(?:#.*)?$`)
	pyAsPart   = regexp.MustCompile(`^\s*([\w.]+)\s+as\s+(\w+)\s*$`)
	//Go import with a name: fp "crypto/sha1", import . "crypto/md5"
	goImportAs = regexp.MustCompile(`^\s*(?:import\s+)?([A-Za-z_]\w*|\.)\s+"([\w./\-]+)"\s*(?://.*)?$`)
	//Rust: use ring as r; use p256::ecdsa as sig; extern crate rsa as r;
	rustUseAs = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use|extern\s+crate)\s+(?:::)?(\w+(?:::\w+)*)\s+as\s+(\w+)\s*;`)
	goVersion = regexp.MustCompile(`^v\d+$`)
	//an exported call with no package before it, the form a dot import allows
	goBareCall = regexp.MustCompile(`(^|[^\w.])([A-Z]\w*\s*\()`)
	//only values that can name an algorithm or a key size are put in
	algValue = regexp.MustCompile(`(?i)md[245]|sha|des|rc[24]|rsa|dsa|ecdh|ecdsa|^ec$|^dh|diffie|ed25519|ed448|x25519|x448|aes|blowfish|chacha|ml-?kem|ml-?dsa|slh|kyber|dilithium|tls|ssl|secp|prime\d|p-?(256|384|521)|curve|hmac`)
	keySizes = map[string]bool{"192": true, "224": true, "256": true, "384": true, "512": true, "521": true, "768": true,
		"1024": true, "1536": true, "2048": true, "3072": true, "4096": true, "8192": true}
)

// constLangs are the rule languages whose files get constants put in; config, manifests and shell
// have their own variable syntax
var constLangs = map[string]bool{"python": true, "java": true, "csharp": true, "javascript": true, "go": true, "c": true,
	"php": true, "ruby": true, "rust": true, "swift": true}

// withConstants returns, for each line that uses a constant defined once in the file, the line with
// the constant's value in its place ("" for every other line); nil when the file has none. Object and
// dict properties (CIPHERS.legacy, CFG["legacy"]) and Python import aliases count as constants too.
// used holds the lines that define a constant the file uses.
func withConstants(lang string, lines []string, comments []bool) (out []string, used map[int]bool) {
	if !constLangs[lang] {
		return nil, nil
	}
	type def struct {
		value string
		line  int
		count int
	}
	defs := map[string]*def{}
	props := map[string]*def{}
	add := func(to map[string]*def, name, value string, i int) {
		if d, ok := to[name]; ok {
			d.count++
			return
		}
		to[name] = &def{value: value, line: i, count: 1}
	}
	aliases := map[string]string{}
	var dotPkgs []string
	for i, line := range lines {
		if comments[i] {
			continue
		}
		if lang == "go" && strings.Contains(line, `"`) {
			if m := goImportAs.FindStringSubmatch(line); m != nil {
				if pkg := goPackageName(m[2]); m[1] == "." {
					dotPkgs = append(dotPkgs, pkg)
				} else if m[1] != "_" && m[1] != pkg {
					aliases[m[1]] = pkg
				}
				continue
			}
		}
		if lang == "rust" && strings.Contains(line, " as ") {
			if m := rustUseAs.FindStringSubmatch(line); m != nil {
				if m[2] != "_" && m[1] != m[2] {
					aliases[m[2]] = m[1]
				}
				continue
			}
		}
		if lang == "python" && strings.Contains(line, " as ") {
			if m := pyImportAs.FindStringSubmatch(line); m != nil {
				for _, part := range strings.Split(m[1], ",") {
					if a := pyAsPart.FindStringSubmatch(part); a != nil && a[1] != a[2] {
						aliases[a[2]] = a[1]
					}
				}
				continue
			}
		}
		if strings.Contains(line, ":") {
			if m := propDef.FindStringSubmatch(line); m != nil && m[1] == m[3] {
				if algValue.MatchString(m[5]) {
					add(props, m[2], m[4]+m[5]+m[4], i)
				}
				continue
			}
		}
		if !strings.Contains(line, "=") && !strings.Contains(line, "define") {
			continue
		}
		if strings.Contains(line, "env") || strings.Contains(line, "ENV") || strings.Contains(line, "getProperty") {
			for _, re := range envDefault {
				line = re.ReplaceAllString(line, "$1$2$1")
			}
		}
		m := constDef.FindStringSubmatch(line)
		if m == nil {
			m = constDefine.FindStringSubmatch(line)
		}
		if m == nil && lang == "c" {
			if d := constDefineIdent.FindStringSubmatch(line); d != nil && d[1] != d[2] && algValue.MatchString(d[2]) {
				add(defs, d[1], d[2], i)
			}
			continue
		}
		if m == nil {
			continue
		}
		value := m[4]
		if m[3] != "" {
			value = m[2] + m[3] + m[2]
		}
		if (m[3] != "" && !algValue.MatchString(m[3])) || (m[4] != "" && !keySizes[m[4]]) {
			continue
		}
		add(defs, m[1], value, i)
	}
	once := func(from map[string]*def) []string {
		var names []string
		for n, d := range from {
			if d.count == 1 {
				names = append(names, regexp.QuoteMeta(n))
			}
		}
		return names
	}
	//names used bare after a dot import belong to that package; with two dot imports it is unclear which
	dotPkg := ""
	if len(dotPkgs) == 1 {
		dotPkg = dotPkgs[0]
	}
	var use, propUse, aliasUse *regexp.Regexp
	if names := once(defs); len(names) > 0 {
		use = regexp.MustCompile(`\b(` + strings.Join(names, "|") + `)\b`)
	}
	if names := once(props); len(names) > 0 {
		alt := strings.Join(names, "|")
		propUse = regexp.MustCompile(`\b[A-Za-z_][\w.]*(?:\.(` + alt + `)\b|\[\s*["'](` + alt + `)["']\s*\])`)
	}
	if len(aliases) > 0 {
		var names []string
		for a := range aliases {
			names = append(names, regexp.QuoteMeta(a))
		}
		before, after := `(^|[^\w.])(`, `)(\s*[.(])`
		if lang == "rust" {
			before, after = `(^|[^\w.:])(`, `)(::)`
		}
		aliasUse = regexp.MustCompile(before + strings.Join(names, "|") + after)
	}
	if use == nil && propUse == nil && aliasUse == nil && dotPkg == "" {
		return nil, nil
	}
	out = make([]string, len(lines))
	used = map[int]bool{}
	found := false
	for i, line := range lines {
		if comments[i] {
			continue
		}
		s := line
		if use != nil && use.MatchString(s) {
			var b strings.Builder
			last := 0
			for _, m := range use.FindAllStringIndex(s, -1) {
				n := s[m[0]:m[1]]
				//the name being set here (a keyword argument, an assignment) is not a use of the constant
				rest := strings.TrimLeft(s[m[1]:], " \t")
				if defs[n].line == i || (strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==")) {
					continue
				}
				b.WriteString(s[last:m[0]])
				b.WriteString(defs[n].value)
				used[defs[n].line] = true
				last = m[1]
			}
			b.WriteString(s[last:])
			s = b.String()
		}
		if propUse != nil {
			s = propUse.ReplaceAllStringFunc(s, func(x string) string {
				m := propUse.FindStringSubmatch(x)
				name := m[1] + m[2]
				return props[name].value
			})
		}
		if aliasUse != nil {
			s = aliasUse.ReplaceAllStringFunc(s, func(x string) string {
				m := aliasUse.FindStringSubmatch(x)
				return m[1] + aliases[m[2]] + m[3]
			})
		}
		if dotPkg != "" {
			s = goBareCall.ReplaceAllString(s, "${1}"+dotPkg+".${2}")
		}
		if s != line {
			out[i] = s
			found = true
		}
	}
	if !found {
		return nil, nil
	}
	return out, used
}

// rustAliasedCrates are the paths of the renamed Rust imports (use ring as r;) written as ring::, the form
// rules look for to tell that a file uses the crate; nil when the file renames none
func rustAliasedCrates(content []byte) []byte {
	if !bytes.Contains(content, []byte(" as ")) {
		return nil
	}
	var out []byte
	for _, line := range SplitLines(content) {
		if m := rustUseAs.FindStringSubmatch(line); m != nil {
			out = append(out, "\n"+m[1]+"::"...)
		}
	}
	return out
}

// goPackageName is the name a Go import path is used by when the import gives none: its last element,
// skipping a major version element (github.com/golang-jwt/jwt/v5) and a gopkg.in version (yaml.v3)
func goPackageName(path string) string {
	parts := strings.Split(path, "/")
	name := parts[len(parts)-1]
	if goVersion.MatchString(name) && len(parts) > 1 {
		name = parts[len(parts)-2]
	}
	if i := strings.Index(name, ".v"); i > 0 {
		name = name[:i]
	}
	return strings.ReplaceAll(name, "-", "_")
}
