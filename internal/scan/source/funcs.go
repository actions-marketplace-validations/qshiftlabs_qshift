package source

import (
	"regexp"
	"strconv"
	"strings"
)

// A finding is placed in the function it is written in, so a report can count the places to change: three
// key generations in one helper are one change. Line based like the rules: a header names the function and
// its body runs to the matching brace, to the end of the indented block, or to the "end" at its indent.

// maxFuncLines bounds a body whose end is not found, so a lost brace does not name a function far below
const maxFuncLines = 3000

// maxHeaderLines bounds how far below a header its body may open
const maxHeaderLines = 15

type bodyKind int

const (
	braces bodyKind = iota
	indented
	endKeyword
	//an Erlang clause, which runs to the line that ends with a full stop
	clause
	//a Dart header: braces of named parameters ({a, b}) are no body, an => body runs to its ;
	dartBody
)

type funcHeader struct {
	re   *regexp.Regexp
	body bodyKind
}

var (
	kotlinFun = regexp.MustCompile(`^\s*(?:(?:public|private|protected|internal|override|open|suspend|inline|operator|infix|tailrec|abstract|final)\s+)*fun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?(\w+)\s*\(`)
	//a C function whose return type is on the line above: static int\nfoo(int x)
	cBareDef = regexp.MustCompile(`^([A-Za-z_]\w*)\s*\([^;]*$`)
	//a Go package-level list or map of algorithms is one place too: var allowed = []jose.SignatureAlgorithm{
	//a Go function or method; a method is named with its type, so two eval methods in one file stay apart
	goFunc      = regexp.MustCompile(`^\s*func\s+(?:\(\s*(?:\w+\s+)?\*?\s*(\w+)(?:\[[^\]]*\])?\s*\)\s*)?(\w+)\s*[\[(]`)
	goVarHeader = regexp.MustCompile(`^(?:var\s+|\t)(\w+)\s*(?:[\w.\[\]*]+\s*)?=\s*\S.*\{.*$`)
	cTypeLine   = regexp.MustCompile(`^[A-Za-z_][\w\s*]*$`)
	//Java, C#, C and Kotlin headers whose parameters go on over the next lines: public Key load(
	cDefOpen = regexp.MustCompile(`^\s*(?:@\w+(?:\([^)]*\))?\s+)*((?:[\w<>\[\],.?*&:]+\s+)+)\*?&?(\w+)\s*\([^)]*$`)
)

var funcHeaderList = map[string][]funcHeader{
	"rust": {{regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+(\w+)`), braces}},
	"php":  {{regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?(\w+)\s*\(`), braces}},
	"swift": {
		{regexp.MustCompile(`^\s*(?:(?:public|private|internal|fileprivate|open|static|class|override|final|mutating|nonmutating|nonisolated|@\w+)\s+)*func\s+(\w+)`), braces},
		{regexp.MustCompile(`^\s*(?:(?:public|private|internal|fileprivate|open|override|required|convenience|nonisolated|@\w+)\s+)*(init|deinit)\b[?!]?\s*[(<{]`), braces},
	},
	//a return type may be generic with spaces (Map<String, List<int>>), the body a block or => expression
	"dart": {
		{regexp.MustCompile(`^\s*(?:(?:static|external|@\w+)\s+)*[\w.]+(?:<[^()=;{}]*>)?\??\s+(\w+)\s*(?:<[^()]*>)?\s*\([^;]*\)\s*(?:async\s*\*?\s*|sync\s*\*\s*)?(?:\{|=>)`), dartBody},
		//constructors: factory Hmac.sha1() {, factory RsaPss.sha256({ over several lines, Hmac(this.h) : super(h);
		{regexp.MustCompile(`^\s*(?:const\s+)?factory\s+([A-Z]\w*(?:\.\w+)?)\s*\(`), dartBody},
		{regexp.MustCompile(`^\s*(?:const\s+)?([A-Z]\w*(?:\.\w+)?)\s*\([^;()]*\)\s*(?:\{|=>|:)`), dartBody},
	},
	"solidity": {{regexp.MustCompile(`^\s*function\s+(\w+)\s*\(`), braces}, {regexp.MustCompile(`^\s*(constructor)\s*\(`), braces}},
	"shell":    {{regexp.MustCompile(`^\s*(?:function\s+)?([\w.:-]+)\s*\(\s*\)\s*\{?\s*$`), braces}, {regexp.MustCompile(`^\s*function\s+([\w.:-]+)\s*\{?\s*$`), braces}},
	"python":   {{regexp.MustCompile(`^\s*(?:async\s+)?def\s+(\w+)\s*\(`), indented}},
	"ruby":     {{regexp.MustCompile(`^\s*def\s+(?:self\.)?([\w?!=]+)`), endKeyword}},
	"lua": {
		{regexp.MustCompile(`^\s*(?:local\s+)?function\s+([\w.:]+)\s*\(`), endKeyword},
		//a table at the left margin, such as a list of allowed algorithms or a module's schema
		{regexp.MustCompile(`^(?:local\s+)?([A-Za-z_][\w.]*)\s*=\s*\{`), braces},
	},
	"erlang": {{regexp.MustCompile(`^\s*defp?\s+(\w+[?!]?)`), endKeyword}},
}

// funcNames returns the innermost named function of each line, "" outside any; nil when the language has
// no headers here
func funcNames(lang string, lines []string, comments []bool) []string {
	headerAt := headerFinder(lang)
	if headerAt == nil {
		return nil
	}
	//a brace in a Lua comment at the end of a line (x = 1, -- {) would open a table that never closes
	if lang == "lua" {
		code := make([]string, len(lines))
		for i, l := range lines {
			code[i] = luaCode(l)
		}
		lines = code
	}
	names := make([]string, len(lines))
	header := make([]int, len(lines))
	for i := range lines {
		if comments[i] {
			continue
		}
		name, kind, ok := headerAt(lines, i)
		if !ok {
			continue
		}
		end := bodyEnd(lines, comments, i, kind)
		//a later header inside this body is nested, so it overwrites the outer name on its own lines
		for j := i; j <= end; j++ {
			names[j] = name
			header[j] = i
		}
	}
	//Erlang and Elixir clauses of one name are one function
	if lang != "erlang" {
		keepApart(names, header, func() []string { return classNames(lang, lines, comments) })
	}
	return names
}

// keepApart names same-name functions of one file apart, so each stays its own place: with their class
// when they are in different classes ("DH.generate"), else with their header line (overloads, several Swift
// init or Go init): "sign (line 40)". classes is read only when two functions share a name.
func keepApart(names []string, header []int, classes func() []string) {
	headersOf := func() map[string]map[int]bool {
		hs := map[string]map[int]bool{}
		for j, n := range names {
			if n == "" {
				continue
			}
			if hs[n] == nil {
				hs[n] = map[int]bool{}
			}
			hs[n][header[j]] = true
		}
		return hs
	}
	headers := headersOf()
	var cls []string
	for j, n := range names {
		if len(headers[n]) < 2 {
			continue
		}
		if cls == nil {
			cls = classes()
		}
		if c := cls[header[j]]; c != "" && !strings.Contains(n, ".") {
			names[j] = c + "." + n
		}
	}
	if cls == nil {
		return
	}
	headers = headersOf()
	for j, n := range names {
		if len(headers[n]) > 1 {
			names[j] = n + " (line " + strconv.Itoa(header[j]+1) + ")"
		}
	}
}

var (
	//"enum class Alg", "public record struct P": the greedy run of words takes the last kind word before the name
	braceClass = regexp.MustCompile(`^\s*(?:(?:public|private|protected|internal|static|final|abstract|sealed|partial|open|data|export|default|fileprivate|readonly|typedef|base|mixin|class|struct|interface|enum|record|@\w+)\s+)*(?:class|struct|interface|enum|extension|object|record|trait|contract|library|union)\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(.*)`)
	rustImpl   = regexp.MustCompile(`^\s*impl\s+(?:[\w:]+\s+for\s+)?(?:\w+::)*([A-Za-z_]\w*)`)
	//words that follow class but name no class: Swift class func and class var, a C struct return type
	notClassName = map[string]bool{"func": true, "var": true, "let": true, "fun": true, "val": true, "def": true, "class": true, "struct": true, "interface": true, "enum": true, "record": true, "static": true, "override": true, "final": true}
	rubyClass    = regexp.MustCompile(`^\s*(?:class|module)\s+((?:[A-Z]\w*::)*[A-Z]\w*)`)
	pyClass      = regexp.MustCompile(`^\s*class\s+([A-Za-z_]\w*)`)
)

// luaCode cuts the comments out of a Lua line: -- to the end, and --[[ ]] block comments that close on
// the line, so { --[[ list ]] "RS256" } keeps its closing brace
func luaCode(l string) string {
	for {
		k := luaDashes(l)
		if k < 0 {
			return l
		}
		m := luaOpen.FindStringSubmatch(l[k+2:])
		if m == nil {
			return l[:k]
		}
		end := strings.Index(l[k+2+len(m[0]):], "]"+m[1]+"]")
		if end < 0 {
			return l[:k]
		}
		l = l[:k] + " " + l[k+2+len(m[0])+end+len(m[1])+2:]
	}
}

// noGenerics drops <...> type parameters, nested ones too: impl<T: Into<Vec<u8>>> Signer for Wrapper<T> {
func noGenerics(line string) string {
	var b strings.Builder
	depth := 0
	for _, c := range line {
		switch {
		case c == '<':
			depth++
		case c == '>' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// classNames returns the innermost class (struct, module, impl, contract) of each line, "" outside any
func classNames(lang string, lines []string, comments []bool) []string {
	out := make([]string, len(lines))
	var re *regexp.Regexp
	kind := braces
	switch lang {
	case "ruby":
		re, kind = rubyClass, endKeyword
	case "python":
		re, kind = pyClass, indented
	case "rust":
		re = rustImpl
	case "java", "csharp", "javascript", "php", "swift", "dart", "solidity", "c":
		re = braceClass
	default:
		return out
	}
	for i := range lines {
		if comments[i] {
			continue
		}
		line := lines[i]
		if lang == "rust" {
			line = noGenerics(line)
		}
		m := re.FindStringSubmatch(line)
		if m == nil || notClassName[m[1]] {
			continue
		}
		//C and C++: struct key *load(void) { is a function returning a struct, not a struct; a ( after a
		//{ or : (class A : public std::function<void(int)> {) is part of the class
		if lang == "c" {
			if k := strings.Index(m[2], "("); k >= 0 && !strings.ContainsAny(m[2][:k], "{:") {
				continue
			}
		}
		for j, end := i, bodyEnd(lines, comments, i, kind); j <= end; j++ {
			out[j] = m[1]
		}
	}
	return out
}

// bareName is the function name a downgrade rule matches: no type and no " (line N)"
func bareName(fn string) string {
	if k := strings.Index(fn, " ("); k >= 0 {
		fn = fn[:k]
	}
	return fn[strings.LastIndexAny(fn, ".:")+1:]
}

// headerFinder returns a function that reads a definition header at line i, or nil for an unknown language
func headerFinder(lang string) func(lines []string, i int) (string, bodyKind, bool) {
	if lang == "go" {
		return func(lines []string, i int) (string, bodyKind, bool) {
			if m := goFunc.FindStringSubmatch(lines[i]); m != nil {
				if m[1] != "" {
					return m[1] + "." + m[2], braces, true
				}
				return m[2], braces, true
			}
			if !strings.HasPrefix(lines[i], "\t\t") {
				if m := goVarHeader.FindStringSubmatch(lines[i]); m != nil && (lines[i][0] == 'v' || inGoVarBlock(lines, i)) {
					return m[1], braces, true
				}
			}
			return "", 0, false
		}
	}
	if hs, ok := funcHeaderList[lang]; ok {
		return func(lines []string, i int) (string, bodyKind, bool) {
			if lang == "erlang" && !strings.Contains(lines[i], "def") {
				return erlangClause(lines, i)
			}
			for _, h := range hs {
				if m := h.re.FindStringSubmatch(lines[i]); m != nil && !cWord[m[1]] && !cWord[firstWord(lines[i])] {
					return m[1], h.body, true
				}
			}
			return "", 0, false
		}
	}
	switch lang {
	case "javascript", "java", "csharp", "c":
		return func(lines []string, i int) (string, bodyKind, bool) {
			line := lines[i]
			if !strings.Contains(line, "(") || strings.HasSuffix(strings.TrimSpace(line), ";") {
				return "", 0, false
			}
			if lang == "java" {
				if m := kotlinFun.FindStringSubmatch(line); m != nil {
					return m[1], braces, true
				}
			}
			if f := parseDefName(lang, line); f != "" {
				return f, braces, true
			}
			if lang == "c" && i > 0 {
				if m := cBareDef.FindStringSubmatch(line); m != nil && !cWord[m[1]] && cTypeLine.MatchString(strings.TrimSpace(lines[i-1])) {
					return m[1], braces, true
				}
			}
			return "", 0, false
		}
	}
	return nil
}

// firstWord is the leading identifier of a line: return, case or await there starts a statement, not a header
func firstWord(line string) string {
	t := strings.TrimLeft(line, " \t")
	k := strings.IndexFunc(t, func(r rune) bool {
		return !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	})
	if k < 0 {
		return t
	}
	return t[:k]
}

// inGoVarBlock reports a line inside a var ( ... ) block
func inGoVarBlock(lines []string, i int) bool {
	for j := i - 1; j >= 0; j-- {
		if l := lines[j]; l != "" && l[0] != '\t' && l[0] != ' ' {
			return strings.HasPrefix(l, "var (") || strings.HasPrefix(l, "const (")
		}
	}
	return false
}

// parseDefName reads the name of a definition header the way the parameter follower does, without
// needing its parameters to be simple
func parseDefName(lang, line string) string {
	if lang == "javascript" {
		for _, re := range jsDef {
			if m := re.FindStringSubmatch(line); m != nil && !cWord[m[1]] {
				return m[1]
			}
		}
		return ""
	}
	m := cDef.FindStringSubmatch(line)
	if m == nil {
		if m = cDefOpen.FindStringSubmatch(line); m == nil {
			return ""
		}
	}
	if types := strings.Fields(m[1]); cWord[types[0]] || cWord[m[2]] {
		return ""
	}
	return m[2]
}

// erlangName is a function clause at the start of a line: handle(Req, State) ->
var erlangName = regexp.MustCompile(`^([a-z]\w*)\s*\(`)

func erlangClause(lines []string, i int) (string, bodyKind, bool) {
	m := erlangName.FindStringSubmatch(lines[i])
	if m == nil {
		return "", 0, false
	}
	//the clause runs to the line that ends with a full stop
	return m[1], clause, true
}

// bodyEnd returns the last line of the body that starts at header line i; i when none is found
func bodyEnd(lines []string, comments []bool, i int, kind bodyKind) int {
	last := min(len(lines)-1, i+maxFuncLines)
	indent := indentOf(lines[i])
	switch kind {
	case braces:
		//an expression body that opens a list over the next lines: fun algs() = listOf(\n "RSA",\n)
		if rest := expressionRest(lines[i]); rest != "" && !strings.Contains(rest, "{") && !balanced(rest) {
			depth := nesting(rest)
			for j := i + 1; j <= last; j++ {
				if comments[j] {
					continue
				}
				if depth += nesting(lines[j]); depth <= 0 {
					return j
				}
			}
			return i
		}
		depth, opened := 0, false
		for j := i; j <= last; j++ {
			if comments[j] {
				continue
			}
			//parameters may run over many lines before the body opens: func New(\n a A,\n b B,\n) (*X, error) {
			if !opened && j > i+maxHeaderLines {
				return i
			}
			for _, c := range codeBraces(lines[j]) {
				if c == '{' {
					depth++
					opened = true
				} else {
					depth--
				}
			}
			//no body: a declaration (int f(void);, an interface or trait method), a one-line expression body
			//(fun f() = x), or a block that closes before one opens (a Swift protocol's func f()); a ; inside
			//the header line itself (= ";" defaults, [u8; 32]) does not end it
			if !opened && ((j > i && strings.Contains(lines[j], ";")) || depth < 0 || (j == i && (endsDeclaration(lines[i]) || expressionBody(lines[i])))) {
				return i
			}
			if opened && depth <= 0 {
				return j
			}
		}
		if opened {
			return last
		}
		return i
	case indented:
		end := i
		for j := i + 1; j <= last; j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" || comments[j] {
				continue
			}
			if indentOf(lines[j]) <= indent {
				//a closing bracket of the signature stays in the header: def f(\n  a,\n):
				if strings.HasPrefix(t, ")") {
					continue
				}
				break
			}
			end = j
		}
		return end
	case dartBody:
		return dartBodyEnd(lines, comments, i, last)
	case endKeyword:
		//a one-line body: def x = 1, def f, do: x, local function f() return 1 end
		if t := strings.TrimSpace(lines[i]); strings.HasSuffix(t, " end") || strings.Contains(t, ", do:") || strings.Contains(lines[i], ") =") {
			return i
		}
		for j := i + 1; j <= last; j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" || comments[j] {
				continue
			}
			in := indentOf(lines[j])
			if in < indent {
				//the enclosing block ended first: no end of our own was found
				return i
			}
			if in == indent && (t == "end" || strings.HasPrefix(t, "end ") || strings.HasPrefix(t, "end)") || strings.HasPrefix(t, "end,")) {
				return j
			}
		}
		return i
	default:
		for j := i; j <= last; j++ {
			if !comments[j] && strings.HasSuffix(strings.TrimSpace(lines[j]), ".") {
				return j
			}
		}
		return i
	}
}

// exprBody matches what follows the parameters of a function without a block: "= x", ": Int = x", "=> x"
var exprBody = regexp.MustCompile(`^\s*(?::\s*[^{};=]+?)?\s*=>?(?:\s|$)`)

// expressionBody reports a header line whose function is one expression that ends on the same line:
// fun f() = x. "fun f() =" goes on over the next lines and keeps the brace reading; "= listOf(" ends where the list closes.
func expressionBody(line string) bool {
	rest := expressionRest(line)
	return rest != "" && balanced(rest)
}

// expressionRest is the expression after "= " or "=> " of a header line without a block, "" when there is none
func expressionRest(line string) string {
	k := strings.LastIndex(line, ")")
	if k < 0 || strings.Contains(line[k:], "{") {
		return ""
	}
	m := exprBody.FindStringIndex(line[k+1:])
	if m == nil {
		return ""
	}
	return strings.TrimSpace(line[k+1+m[1]:])
}

// balanced reports a piece of code whose (, [ and { all close on it, outside "strings"
func balanced(s string) bool {
	depth, open := scanNesting(s)
	return depth == 0 && !open
}

// nesting is how many (, [ and { a line opens minus the ones it closes, outside "strings" and // comments
func nesting(s string) int {
	depth, _ := scanNesting(s)
	return depth
}

func scanNesting(s string) (int, bool) {
	depth := 0
	var q byte
	for k := 0; k < len(s); k++ {
		c := s[k]
		switch {
		case q != 0:
			if c == '\\' {
				k++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'' || c == '`':
			q = c
		case c == '/' && k+1 < len(s) && s[k+1] == '/':
			return depth, false
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		}
	}
	return depth, q != 0
}

// endsDeclaration reports a header line that ends with ; outside a // comment: int f(void);
func endsDeclaration(line string) bool {
	if k := strings.Index(line, "//"); k >= 0 {
		line = line[:k]
	}
	return strings.HasSuffix(strings.TrimSpace(line), ";")
}

// dartBodyEnd ends a Dart function: { } inside the parameter list are named parameters, not the body;
// a header that ends without a block (=> expression, initializer list, redirect) runs to its ;
func dartBodyEnd(lines []string, comments []bool, i, last int) int {
	parens, depth, opened := 0, 0, false
	for j := i; j <= last; j++ {
		if comments[j] {
			continue
		}
		if !opened && j > i+maxHeaderLines {
			return i
		}
		for _, c := range codeChars(lines[j], "(){}") {
			switch {
			case opened:
				if c == '{' {
					depth++
				} else if c == '}' {
					if depth--; depth == 0 {
						return j
					}
				}
			case c == '(':
				parens++
			case c == ')':
				parens = max(parens-1, 0)
			case c == '{' && parens == 0:
				depth, opened = 1, true
			}
		}
		if !opened && parens == 0 && endsDeclaration(lines[j]) {
			return j
		}
	}
	if opened {
		return last
	}
	return i
}

// codeBraces returns the { and } of a line outside "strings", 'c' characters and // comments
func codeBraces(line string) []byte {
	return codeChars(line, "{}")
}

// codeChars returns the characters of set in a line outside "strings", 'c' characters and // comments
func codeChars(line, set string) []byte {
	var out []byte
	var q byte
	for k := 0; k < len(line); k++ {
		c := line[k]
		switch {
		case q != 0:
			if c == '\\' {
				k++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '`':
			q = c
		case c == '\'':
			//a character literal ('{', '\n'), not a Rust lifetime or an apostrophe
			if k+2 < len(line) && line[k+2] == '\'' {
				k += 2
			} else if k+3 < len(line) && line[k+1] == '\\' && line[k+3] == '\'' {
				k += 3
			}
		case c == '/' && k+1 < len(line) && line[k+1] == '/':
			return out
		case c == '#' && k == 0:
			return out
		case strings.IndexByte(set, c) >= 0:
			out = append(out, c)
		}
	}
	return out
}

// indentOf is the width of the spaces and tabs a line starts with
func indentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}
