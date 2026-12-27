// Command oddbox takes several boxtriage bundles and says which host is not
// like the others.
//
// snapdiff compares two bundles and answers "what changed here". Across a
// fleet the question is different: forty servers were built from the same
// image, one of them is serving something the others do not, and reading forty
// reports side by side is not a method. The useful answer is not a diff, it is
// a ranking: which host stands out, and on which lines.
//
// A difference is not a fault. A host with a newer package is different and
// fine. oddbox prints what makes a host unusual and the exact lines behind it,
// and leaves the judgement to the reader.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

const version = "0.1.0"

const (
	exitOK      = 0
	exitFailed  = 1
	exitProblem = 2
)

// ---------------------------------------------------------------- bundle

type fileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Check  string `json:"check"`
}

type checkEntry struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type manifest struct {
	FormatVersion int       `json:"format_version"`
	Tool          string    `json:"tool"`
	Started       time.Time `json:"started"`
	Host          struct {
		Hostname string `json:"hostname"`
	} `json:"host"`
	Checks []checkEntry `json:"checks"`
	Files  []fileEntry  `json:"files"`
}

type bundle struct {
	Path     string
	Manifest manifest
	Files    map[string][]byte
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// open reads a bundle and refuses one that is not intact: a fleet comparison
// built on a bundle somebody edited would point at the wrong host.
func open(p string) (*bundle, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s is not a boxtriage bundle: %v", p, err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s is not a readable bundle: %v", p, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		files[hdr.Name] = body
	}

	raw, ok := files["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("%s has no manifest.json", p)
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s has a manifest that is not JSON: %v", p, err)
	}
	if m.FormatVersion != 1 {
		return nil, fmt.Errorf("%s is manifest format %d, and this reads format 1", p, m.FormatVersion)
	}
	recorded, ok := files["manifest.sha256"]
	if !ok {
		return nil, fmt.Errorf("%s has no manifest.sha256, so the manifest itself cannot be checked", p)
	}
	if f := strings.Fields(string(recorded)); len(f) == 0 || f[0] != sum(raw) {
		return nil, fmt.Errorf("%s is not intact: manifest.json does not match the hash recorded beside it", p)
	}
	for _, fe := range m.Files {
		body, ok := files[fe.Path]
		if !ok {
			return nil, fmt.Errorf("%s is not intact: %s is listed in the manifest but missing from the bundle", p, fe.Path)
		}
		if sum(body) != fe.SHA256 {
			return nil, fmt.Errorf("%s is not intact: %s was changed after collection", p, fe.Path)
		}
	}
	return &bundle{Path: p, Manifest: m, Files: files}, nil
}

// ---------------------------------------------------------------- lines

var digits = regexp.MustCompile(`[0-9]+`)

// normalise blanks the numbers in a line. An uptime, a pid, a load average and
// a port number all differ between two healthy hosts, and comparing them turns
// a fleet into noise. The raw line is kept so a reader still sees the values.
func normalise(line string) string {
	s := digits.ReplaceAllString(strings.TrimSpace(line), "N")
	return strings.Join(strings.Fields(s), " ")
}

// contentLines is the captured output of one artifact, without the collector's
// header and without blank lines.
func contentLines(body []byte) []string {
	text := strings.TrimSuffix(string(body), "\n")
	if text == "" {
		return nil
	}
	raw := strings.Split(text, "\n")
	start := 0
	for i, l := range raw {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "# command:") || strings.HasPrefix(t, "# file:") ||
			strings.HasPrefix(t, "# exit:") || strings.HasPrefix(t, "# error:") {
			start = i + 1
			continue
		}
		break
	}
	var out []string
	for _, l := range raw[start:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		out = append(out, l)
	}
	return out
}

// ---------------------------------------------------------------- compare

// Host is one bundle in the comparison.
type Host struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Checks int    `json:"checks"`
}

// Odd is one line that makes a host different, with the hosts on the other
// side of the comparison.
type Odd struct {
	Artifact string `json:"artifact"`
	Kind     string `json:"kind"` // "only here" or "missing"
	Text     string `json:"text"`
	Others   int    `json:"others"`
}

// Finding is one host and what makes it stand out.
type Finding struct {
	Host    string `json:"host"`
	Unique  int    `json:"unique"`
	Missing int    `json:"missing"`
	Score   int    `json:"score"`
	Lines   []Odd  `json:"lines"`
}

// Report is the whole answer.
type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Hosts     []Host    `json:"hosts"`
	Artifacts int       `json:"artifacts"`
	Lines     int       `json:"lines"`
	Findings  []Finding `json:"findings"`
	Note      string    `json:"note,omitempty"`
}

// compare ranks the hosts. With fewer than three hosts there is no majority to
// be different from, so it says that instead of inventing one.
func compare(bundles []*bundle) Report {
	rep := Report{Tool: "oddbox", Version: version}
	names := map[string]bool{}
	for _, b := range bundles {
		name := b.Manifest.Host.Hostname
		if name == "" {
			name = path.Base(b.Path)
		}
		if names[name] {
			name = name + " (" + path.Base(b.Path) + ")"
		}
		names[name] = true
		rep.Hosts = append(rep.Hosts, Host{Name: name, Path: b.Path, Checks: len(b.Manifest.Checks)})
	}
	if len(bundles) < 3 {
		rep.Note = fmt.Sprintf("%d bundles is not a fleet: with fewer than three hosts there is no majority to stand out from, and two bundles are what snapdiff is for", len(bundles))
		return rep
	}

	// artifact -> normalised line -> which hosts have it, with one raw example
	type lineFacts struct {
		raw   string
		hosts map[int]bool
	}
	byArtifact := map[string]map[string]*lineFacts{}
	for i, b := range bundles {
		for p, body := range b.Files {
			if p == "manifest.json" || p == "manifest.sha256" {
				continue
			}
			for _, line := range contentLines(body) {
				key := normalise(line)
				if key == "" {
					continue
				}
				if byArtifact[p] == nil {
					byArtifact[p] = map[string]*lineFacts{}
				}
				lf, ok := byArtifact[p][key]
				if !ok {
					lf = &lineFacts{raw: strings.TrimSpace(line), hosts: map[int]bool{}}
					byArtifact[p][key] = lf
				}
				lf.hosts[i] = true
			}
		}
	}
	rep.Artifacts = len(byArtifact)

	n := len(bundles)
	findings := make([]Finding, n)
	for i, h := range rep.Hosts {
		findings[i] = Finding{Host: h.Name}
	}

	artifacts := make([]string, 0, len(byArtifact))
	for p := range byArtifact {
		artifacts = append(artifacts, p)
	}
	sort.Strings(artifacts)

	for _, p := range artifacts {
		lines := byArtifact[p]
		rep.Lines += len(lines)
		keys := make([]string, 0, len(lines))
		for k := range lines {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lf := lines[k]
			others := n - len(lf.hosts)
			switch {
			case len(lf.hosts) == 1 && n >= 3:
				// One host has this line and nobody else does.
				for i := range bundles {
					if lf.hosts[i] {
						findings[i].Unique++
						findings[i].Lines = append(findings[i].Lines, Odd{Artifact: p, Kind: "only here", Text: lf.raw, Others: n - 1})
					}
				}
			case others == 1 && len(lf.hosts) >= 2:
				// Every host but one has this line.
				for i := range bundles {
					if !lf.hosts[i] {
						findings[i].Missing++
						findings[i].Lines = append(findings[i].Lines, Odd{Artifact: p, Kind: "missing", Text: lf.raw, Others: len(lf.hosts)})
					}
				}
			}
		}
	}

	for i := range findings {
		findings[i].Score = findings[i].Unique + findings[i].Missing
		sort.SliceStable(findings[i].Lines, func(a, b int) bool {
			if findings[i].Lines[a].Artifact != findings[i].Lines[b].Artifact {
				return findings[i].Lines[a].Artifact < findings[i].Lines[b].Artifact
			}
			return findings[i].Lines[a].Kind < findings[i].Lines[b].Kind
		})
	}
	sort.SliceStable(findings, func(a, b int) bool {
		if findings[a].Score != findings[b].Score {
			return findings[a].Score > findings[b].Score
		}
		return findings[a].Host < findings[b].Host
	})
	rep.Findings = findings
	return rep
}

// ---------------------------------------------------------------- cli

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("oddbox", flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() {
		fmt.Fprint(errw, `oddbox `+version+`

Takes several boxtriage bundles and says which host is not like the others.

  oddbox [-json] [-only check] [-top N] bundle.tar.gz [more bundles]

  -json          machine readable report
  -only check    compare only this check, repeatable
  -top N         show at most N lines per host (default 12)
  -all           also list the hosts with nothing unusual about them

A difference is not a fault: a host with a newer package is different and
fine. The report says what makes a host unusual and leaves that judgement to
the reader. At least three bundles are needed before "unusual" means anything.
`)
	}
	asJSON := fs.Bool("json", false, "machine readable report")
	top := fs.Int("top", 12, "lines to show per host")
	showAll := fs.Bool("all", false, "also list hosts with nothing unusual")
	var only stringList
	fs.Var(&only, "only", "compare only this check, repeatable")

	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(out, "oddbox "+version)
		return exitOK
	}
	if err := fs.Parse(reorder(args, map[string]bool{"-only": true, "--only": true, "-top": true, "--top": true})); err != nil {
		return exitProblem
	}
	if fs.NArg() < 2 {
		fs.Usage()
		fmt.Fprintln(errw, "oddbox: at least two bundles are needed")
		return exitProblem
	}

	var bundles []*bundle
	for _, p := range fs.Args() {
		b, err := open(p)
		if err != nil {
			fmt.Fprintf(errw, "oddbox: %v\n", err)
			return exitProblem
		}
		if len(only) > 0 {
			b.Files = filterChecks(b.Files, only)
		}
		bundles = append(bundles, b)
	}

	rep := compare(bundles)

	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return exitProblem
		}
		return exitOK
	}

	printReport(out, rep, *top, *showAll)
	return exitOK
}

func printReport(w io.Writer, rep Report, top int, showAll bool) {
	fmt.Fprintf(w, "oddbox %s\n", version)
	names := make([]string, 0, len(rep.Hosts))
	for _, h := range rep.Hosts {
		names = append(names, h.Name)
	}
	fmt.Fprintf(w, "bundles   %d  %s\n", len(rep.Hosts), strings.Join(names, " "))
	fmt.Fprintf(w, "compared  %d artifacts, %d distinct lines\n", rep.Artifacts, rep.Lines)

	if rep.Note != "" {
		fmt.Fprintf(w, "\n%s\n", rep.Note)
		return
	}

	var odd []Finding
	for _, f := range rep.Findings {
		if f.Score > 0 {
			odd = append(odd, f)
		}
	}
	if len(odd) == 0 {
		fmt.Fprintf(w, "\nno host stands out: every host has the same lines, up to the numbers in them\n")
		return
	}

	top1 := odd[0]
	fmt.Fprintf(w, "\nthe one that stands out\n  %-12s %s only here, %s every other host has\n", top1.Host, count(top1.Unique, "line"), count(top1.Missing, "line"))

	for _, f := range odd {
		fmt.Fprintf(w, "\n%s  %s only here, %s missing\n", f.Host, count(f.Unique, "line"), count(f.Missing, "line"))
		shown := f.Lines
		if len(shown) > top {
			shown = shown[:top]
		}
		last := ""
		for _, l := range shown {
			if l.Artifact != last {
				fmt.Fprintf(w, "  %s\n", l.Artifact)
				last = l.Artifact
			}
			fmt.Fprintf(w, "    %-10s %s\n", l.Kind, trim(l.Text, 120))
		}
		if len(f.Lines) > top {
			fmt.Fprintf(w, "    and %d more lines\n", len(f.Lines)-top)
		}
	}

	if showAll {
		for _, f := range rep.Findings {
			if f.Score == 0 {
				fmt.Fprintf(w, "\n%s  nothing unusual\n", f.Host)
			}
		}
	}
}

// filterChecks keeps only the artifacts of the named checks.
func filterChecks(files map[string][]byte, checks []string) map[string][]byte {
	out := map[string][]byte{}
	for p, body := range files {
		for _, c := range checks {
			if strings.HasPrefix(p, "raw/"+c+"/") {
				out[p] = body
				break
			}
		}
	}
	return out
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// reorder moves flags to the front so they may follow the bundle arguments.
func reorder(args []string, withValue map[string]bool) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if withValue[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// count prints a number with its noun, so the report never says "1 lines".
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
