package deps

import (
	"path"
	"sort"
	"strings"
)

// npmEntry is one entry of "packages" in a package-lock.json (lockfileVersion 2 and 3), keyed by its folder
type npmEntry struct {
	Version  string            `json:"version"`
	Link     bool              `json:"link"`
	Deps     map[string]string `json:"dependencies"`
	Dev      map[string]string `json:"devDependencies"`
	Optional map[string]string `json:"optionalDependencies"`
	Peer     map[string]string `json:"peerDependencies"`
}

// npmDirect says for each installed folder of a lock file which direct dependency of the project (or of
// one of its workspaces) brings it in, by the shortest path; direct dependencies themselves map to "".
// Folders nothing leads to are left out.
func npmDirect(pkgs map[string]npmEntry) map[string]string {
	out := map[string]string{}
	var queue, roots []string
	for key := range pkgs {
		if !strings.Contains(key, "node_modules/") {
			roots = append(roots, key)
		}
	}
	sort.Strings(roots)
	for _, r := range roots {
		for _, name := range npmNeeds(pkgs[r], true) {
			at, ok := npmResolve(pkgs, r, name)
			if _, seen := out[at]; ok && !seen {
				out[at] = ""
				queue = append(queue, at)
			}
		}
	}
	for ; len(queue) > 0; queue = queue[1:] {
		from := queue[0]
		direct := out[from]
		if direct == "" {
			direct = npmFolderName(from)
		}
		for _, name := range npmNeeds(pkgs[from], false) {
			at, ok := npmResolve(pkgs, from, name)
			if _, seen := out[at]; ok && !seen {
				out[at] = direct
				queue = append(queue, at)
			}
		}
	}
	return out
}

// npmNeeds are the names a package asks for, sorted; dev dependencies only count for the project itself
func npmNeeds(e npmEntry, root bool) []string {
	set := map[string]bool{}
	lists := []map[string]string{e.Deps, e.Optional, e.Peer}
	if root {
		lists = append(lists, e.Dev)
	}
	for _, l := range lists {
		for n := range l {
			set[n] = true
		}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// npmResolve finds the folder a package gets name from, the way Node looks it up: its own node_modules
// first, then the one of each folder above. A link (a workspace) is not followed: it is a root itself.
func npmResolve(pkgs map[string]npmEntry, from, name string) (string, bool) {
	for dir := from; ; dir = path.Dir(dir) {
		if dir == "." {
			dir = ""
		}
		if path.Base(dir) != "node_modules" {
			at := strings.TrimPrefix(dir+"/node_modules/"+name, "/")
			if e, ok := pkgs[at]; ok {
				return at, !e.Link
			}
		}
		if dir == "" {
			return "", false
		}
	}
}

// npmFolderName is the package name of a lock file key: node_modules/a/node_modules/@b/c is @b/c
func npmFolderName(key string) string {
	const nm = "node_modules/"
	return key[strings.LastIndex(key, nm)+len(nm):]
}
