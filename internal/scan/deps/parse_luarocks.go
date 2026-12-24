package deps

import (
	"regexp"
	"strings"
)

// LuaRocks (Lua, OpenResty): a .rockspec names its dependencies, luarocks.lock pins them
var (
	//dependencies = {    (build_ and test_dependencies are left out: tools and tests, not the shipped code)
	rockDepsStart = regexp.MustCompile(`^\s*dependencies\s*=\s*(\{)?`)
	//"lua-resty-openssl == 1.5.1", "luaossl", "lua >= 5.1", "penlight >= 1.0, < 2.0"
	rockString = regexp.MustCompile(`"([^"\n]*)"|'([^'\n]*)'`)
	rockDep    = regexp.MustCompile(`^\s*([A-Za-z0-9][\w.-]*)\s*(.*?)\s*$`)
	rockExact  = regexp.MustCompile(`^==?\s*([^\s,<>=~]+)$`)
	//["lua-resty-openssl"] = "1.5.1-1",
	rockLockDep = regexp.MustCompile(`\[\s*["']([A-Za-z0-9][\w.-]*)["']\s*\]\s*=\s*["']([^"']+)["']`)
)

func parseRockspec(f *file, _ []byte) {
	in, pending := false, false
	for i, raw := range f.lines {
		line := luaCode(raw)
		if !in {
			if pending {
				if t := strings.TrimSpace(line); strings.HasPrefix(t, "{") {
					in, pending, line = true, false, t[1:]
				} else if t != "" {
					pending = false
					continue
				} else {
					continue
				}
			} else {
				m := rockDepsStart.FindStringSubmatchIndex(line)
				if m == nil {
					continue
				}
				if m[2] < 0 {
					pending = true
					continue
				}
				in, line = true, line[m[1]:]
			}
		}
		body := line
		if end := closingBrace(line); end >= 0 {
			body, in = line[:end], false
		}
		for _, s := range rockString.FindAllStringSubmatch(body, -1) {
			m := rockDep.FindStringSubmatch(s[1] + s[2])
			if m == nil || luaRuntime(m[1]) {
				continue
			}
			//LuaRocks ~= is "not equal", not Python's compatible release
			spec := strings.ReplaceAll(m[2], "~=", "!=")
			if e := rockExact.FindStringSubmatch(spec); e != nil {
				f.add("luarocks", m[1], rockVersion(e[1]), isPlainVersion(rockVersion(e[1])), false, i+1)
			} else {
				f.add("luarocks", m[1], spec, false, false, i+1)
			}
		}
	}
}

func parseLuarocksLock(f *file, _ []byte) {
	for i, raw := range f.lines {
		for _, m := range rockLockDep.FindAllStringSubmatch(luaCode(raw), -1) {
			if !luaRuntime(m[1]) {
				f.add("luarocks", m[1], rockVersion(m[2]), true, true, i+1)
			}
		}
	}
}

// luaRuntime reports the interpreter itself, which a rockspec lists like a package
func luaRuntime(name string) bool {
	return name == "lua" || name == "luajit"
}

// rockVersion drops the rockspec revision: 1.5.1-1 is version 1.5.1
func rockVersion(v string) string {
	if i := strings.LastIndex(v, "-"); i > 0 && strings.Trim(v[i+1:], "0123456789") == "" {
		return v[:i]
	}
	return v
}

// luaCode cuts a -- comment off a line, outside quoted strings
func luaCode(line string) string {
	var q byte
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case q != 0:
			if c == '\\' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '-' && i+1 < len(line) && line[i+1] == '-':
			return line[:i]
		}
	}
	return line
}

// closingBrace returns the index of the first } outside quoted strings, -1 when none
func closingBrace(line string) int {
	var q byte
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case q != 0:
			if c == '\\' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '}':
			return i
		}
	}
	return -1
}
