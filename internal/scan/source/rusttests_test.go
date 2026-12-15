package source

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRustTestLines(t *testing.T) {
	src := `use libp2p::{noise, tcp, yamux};

fn build() {
    let s = "}";
    let c = '}';
    let b = b.with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default);
}

#[cfg(test)]
mod tests {
    use super::*;
    // a } in a comment
    /* and { in a block */
    fn helper<'a>(x: &'a str) -> char { '{' }
    #[test]
    fn t() {
        let t = noise::Config::new(&k).unwrap();
    }
}

#[cfg(all(test, feature = "x"))]
mod more;

fn after() {}
`
	lines := SplitLines([]byte(src))
	in := rustTestLines(lines)
	var marked []string
	for i, b := range in {
		if b {
			marked = append(marked, strconv.Itoa(i+1))
		}
	}
	//lines 9-19 are the test module, 21-22 the module in its own file
	want := "9,10,11,12,13,14,15,16,17,18,19,21,22"
	if got := strings.Join(marked, ","); got != want {
		t.Errorf("marked lines %s, want %s", got, want)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "net.rs"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	set := builtinSet(t)
	fs, _, err := Scan(root, set, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Location.Line != 6 || fs[0].RuleID != "rust-libp2p-noise" {
		t.Errorf("default scan: %v", fs)
	}
	fs, _, _ = Scan(root, set, Options{Tests: true})
	if len(fs) != 2 || fs[0].Suppressed || !fs[1].Suppressed || fs[1].SuppressReason != TestReason {
		t.Errorf("--tests: %+v", fs)
	}
	fs, _, _ = Scan(root, set, Options{NoDefaultIgnores: true})
	if len(fs) != 2 || fs[1].Suppressed {
		t.Errorf("--no-default-ignores: %+v", fs)
	}
}
