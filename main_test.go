package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeBundle builds a bundle the way boxtriage does.
func writeBundle(t *testing.T, dir, name, host string, files map[string]string) string {
	t.Helper()

	type fileEntry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
		Check  string `json:"check"`
	}

	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sortStrings(paths)

	var entries []fileEntry
	for _, p := range paths {
		body := []byte(files[p])
		h := sha256.Sum256(body)
		entries = append(entries, fileEntry{Path: p, SHA256: hex.EncodeToString(h[:]), Size: int64(len(body)), Check: "x"})
	}
	m := map[string]any{
		"format_version": 1,
		"tool":           "boxtriage",
		"version":        "0.1.0",
		"started":        time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		"finished":       time.Date(2026, 12, 17, 9, 0, 2, 0, time.UTC),
		"host":           map[string]any{"hostname": host},
		"checks":         []any{map[string]any{"id": "sockets", "status": "review"}},
		"files":          entries,
	}
	blob, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(blob)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(n string, body []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range paths {
		add(p, []byte(files[p]))
	}
	add("manifest.json", blob)
	add("manifest.sha256", []byte(hex.EncodeToString(h[:])+"  manifest.json\n"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, name)
	if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func baseFiles() map[string]string {
	return map[string]string{
		"raw/sockets/ss-tulpn.txt": "# command: ss -tulpn\n# exit: 0\n" +
			"tcp LISTEN 0 4096 *:22 *:* users:((\"sshd\",pid=812,fd=3))\n" +
			"tcp LISTEN 0 4096 127.0.0.1:5432 *:* users:((\"postgres\",pid=901,fd=4))\n",
		"raw/suid/find4000.txt": "# command: find\n/usr/bin/sudo\n/usr/bin/passwd\n",
	}
}

// fleet writes three identical hosts plus whatever the caller changes.
func fleet(t *testing.T, tweak func(host string, files map[string]string) map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	var out []string
	for _, host := range []string{"web1", "web2", "web3"} {
		files := baseFiles()
		if tweak != nil {
			files = tweak(host, files)
		}
		out = append(out, writeBundle(t, dir, host+".tar.gz", host, files))
	}
	return out
}

func openAll(t *testing.T, paths []string) []*bundle {
	t.Helper()
	var out []*bundle
	for _, p := range paths {
		b, err := open(p)
		if err != nil {
			t.Fatalf("open(%s): %v", p, err)
		}
		out = append(out, b)
	}
	return out
}

func TestHostWithAnExtraLineStandsOut(t *testing.T) {
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		if host == "web3" {
			files["raw/sockets/ss-tulpn.txt"] += "tcp LISTEN 0 4096 *:8099 *:* users:((\"python3\",pid=77,fd=5))\n"
		}
		return files
	})

	rep := compare(openAll(t, paths))
	if len(rep.Findings) != 3 {
		t.Fatalf("%d findings, want one per host", len(rep.Findings))
	}
	top := rep.Findings[0]
	if top.Host != "web3" {
		t.Fatalf("the host that stands out is %q, want web3", top.Host)
	}
	if top.Unique != 1 || top.Missing != 0 {
		t.Errorf("score = %d unique, %d missing; want 1 and 0", top.Unique, top.Missing)
	}
	if len(top.Lines) != 1 || !strings.Contains(top.Lines[0].Text, "8099") {
		t.Fatalf("the line behind the finding is not the socket: %+v", top.Lines)
	}
	if top.Lines[0].Kind != "only here" {
		t.Errorf("kind = %q", top.Lines[0].Kind)
	}
	if rep.Findings[1].Score != 0 {
		t.Errorf("a normal host was given a score of %d", rep.Findings[1].Score)
	}
}

func TestHostMissingALineStandsOut(t *testing.T) {
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		if host == "web2" {
			files["raw/suid/find4000.txt"] = "# command: find\n/usr/bin/sudo\n"
		}
		return files
	})

	rep := compare(openAll(t, paths))
	top := rep.Findings[0]
	if top.Host != "web2" || top.Missing != 1 {
		t.Fatalf("finding = %+v, want web2 with one missing line", top)
	}
	if top.Lines[0].Kind != "missing" || !strings.Contains(top.Lines[0].Text, "/usr/bin/passwd") {
		t.Errorf("the missing line is not named: %+v", top.Lines[0])
	}
}

func TestNumbersInALineAreNotADifference(t *testing.T) {
	// The pid in a socket line differs between two healthy hosts. Comparing it
	// would make every host in the fleet odd.
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		if host == "web2" {
			files["raw/sockets/ss-tulpn.txt"] = strings.Replace(files["raw/sockets/ss-tulpn.txt"], "pid=812", "pid=4091", 1)
		}
		return files
	})

	rep := compare(openAll(t, paths))
	for _, f := range rep.Findings {
		if f.Score != 0 {
			t.Errorf("%s was called odd because of a number: %+v", f.Host, f.Lines)
		}
	}
}

func TestIdenticalHostsHaveNoOutlier(t *testing.T) {
	rep := compare(openAll(t, fleet(t, nil)))
	for _, f := range rep.Findings {
		if f.Score != 0 {
			t.Errorf("%s was called odd in a fleet of identical hosts", f.Host)
		}
	}
}

func TestTwoBundlesAreNotAFleet(t *testing.T) {
	dir := t.TempDir()
	a := writeBundle(t, dir, "a.tar.gz", "web1", baseFiles())
	b := writeBundle(t, dir, "b.tar.gz", "web2", baseFiles())

	rep := compare(openAll(t, []string{a, b}))
	if rep.Note == "" {
		t.Fatal("two bundles produced a verdict instead of saying there is no fleet to compare against")
	}
	if len(rep.Findings) != 0 {
		t.Errorf("two bundles produced %d findings", len(rep.Findings))
	}
	if !strings.Contains(rep.Note, "snapdiff") {
		t.Errorf("the note does not point at the tool for two bundles: %s", rep.Note)
	}
}

func TestTheWorstHostIsFirst(t *testing.T) {
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		switch host {
		case "web2":
			files["raw/suid/find4000.txt"] += "/opt/web2-helper\n"
		case "web3":
			files["raw/suid/find4000.txt"] += "/opt/thing/suid-helper\n/opt/thing/second\n"
		}
		return files
	})

	rep := compare(openAll(t, paths))
	// web3 has two lines nobody else has, web2 one, and web1 none.
	if rep.Findings[0].Host != "web3" || rep.Findings[0].Score < rep.Findings[1].Score {
		t.Fatalf("ranking = %+v, want web3 first", rep.Findings)
	}
	if rep.Findings[1].Host != "web2" {
		t.Errorf("second place = %q, want web2", rep.Findings[1].Host)
	}
	if rep.Findings[2].Host != "web1" || rep.Findings[2].Score != 0 {
		t.Errorf("the untouched host should be last with no score: %+v", rep.Findings[2])
	}
}

func TestCollectorHeadersAreNotCompared(t *testing.T) {
	// The header records the command that produced the artifact. Two hosts that
	// ran the same check write the same header, but a different build of the
	// collector could write a different one, and that is not a host difference.
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		if host == "web2" {
			files["raw/sockets/ss-tulpn.txt"] = "# command: ss -tulpn (build 2)\n# exit: 0\n" +
				"tcp LISTEN 0 4096 *:22 *:* users:((\"sshd\",pid=812,fd=3))\n" +
				"tcp LISTEN 0 4096 127.0.0.1:5432 *:* users:((\"postgres\",pid=901,fd=4))\n"
		}
		return files
	})

	rep := compare(openAll(t, paths))
	for _, f := range rep.Findings {
		if f.Score != 0 {
			t.Errorf("%s was called odd because of a collector header", f.Host)
		}
	}
}

func TestOnlyNarrowsTheComparison(t *testing.T) {
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		if host == "web3" {
			files["raw/suid/find4000.txt"] += "/opt/web2-helper\n"
		}
		return files
	})

	var out, errw bytes.Buffer
	code := run([]string{"-json", "-only", "sockets", paths[0], paths[1], paths[2]}, &out, &errw)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("the JSON does not parse: %v\n%s", err, out.String())
	}
	for _, f := range rep.Findings {
		if f.Score != 0 {
			t.Errorf("-only sockets still compared another check: %+v", f)
		}
	}
}

func TestJSONReport(t *testing.T) {
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		if host == "web3" {
			files["raw/sockets/ss-tulpn.txt"] += "tcp LISTEN 0 4096 *:8099 *:* users:((\"python3\",pid=77,fd=5))\n"
		}
		return files
	})

	var out, errw bytes.Buffer
	if code := run([]string{"-json", paths[0], paths[1], paths[2]}, &out, &errw); code != exitOK {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("the JSON does not parse: %v", err)
	}
	if rep.Tool != "oddbox" || len(rep.Hosts) != 3 {
		t.Errorf("report = %+v", rep)
	}
	if rep.Findings[0].Host != "web3" || rep.Findings[0].Lines[0].Artifact != "raw/sockets/ss-tulpn.txt" {
		t.Errorf("the JSON finding does not carry the artifact: %+v", rep.Findings[0])
	}
}

func TestTopLimitsTheLinesShown(t *testing.T) {
	paths := fleet(t, func(host string, files map[string]string) map[string]string {
		if host == "web3" {
			for i := 0; i < 20; i++ {
				files["raw/suid/find4000.txt"] += "/opt/extra-" + strings.Repeat("x", i) + "\n"
			}
		}
		return files
	})

	var out, errw bytes.Buffer
	if code := run([]string{"-top", "3", paths[0], paths[1], paths[2]}, &out, &errw); code != exitOK {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if !strings.Contains(out.String(), "and 17 more lines") {
		t.Errorf("-top 3 did not say how many lines it left out:\n%s", out.String())
	}
}

func TestRefusesABundleEditedAfterCollection(t *testing.T) {
	dir := t.TempDir()
	path := writeBundle(t, dir, "a.tar.gz", "web1", baseFiles())

	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	gzIn, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gzIn)
	var buf bytes.Buffer
	gzOut := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzOut)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		body := new(bytes.Buffer)
		body.ReadFrom(tr)
		if strings.HasSuffix(hdr.Name, "find4000.txt") {
			body.Reset()
			body.WriteString("/tmp/planted\n")
			hdr.Size = int64(body.Len())
		}
		tw.WriteHeader(hdr)
		tw.Write(body.Bytes())
	}
	tw.Close()
	gzOut.Close()
	in.Close()

	edited := filepath.Join(t.TempDir(), "edited.tar.gz")
	if err := os.WriteFile(edited, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := open(edited); err == nil {
		t.Fatal("a bundle edited after collection was accepted")
	}
}

func TestBadCommandLines(t *testing.T) {
	dir := t.TempDir()
	a := writeBundle(t, dir, "a.tar.gz", "web1", baseFiles())

	plain := filepath.Join(dir, "notes.tar.gz")
	if err := os.WriteFile(plain, []byte("not a bundle\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no bundles", nil},
		{"one bundle", []string{a}},
		{"a file that is not a bundle", []string{a, plain}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errw bytes.Buffer
			if code := run(tc.args, &out, &errw); code != exitProblem {
				t.Errorf("exit %d, want %d", code, exitProblem)
			}
		})
	}
}

func TestTwoBundlesFromTheSameHostnameStayApart(t *testing.T) {
	dir := t.TempDir()
	a := writeBundle(t, dir, "monday.tar.gz", "web1", baseFiles())
	files := baseFiles()
	files["raw/suid/find4000.txt"] += "/opt/web2-helper\n"
	b := writeBundle(t, dir, "tuesday.tar.gz", "web1", files)
	c := writeBundle(t, dir, "other.tar.gz", "web2", baseFiles())

	rep := compare(openAll(t, []string{a, b, c}))
	names := map[string]bool{}
	for _, h := range rep.Hosts {
		if names[h.Name] {
			t.Errorf("two bundles share the name %q, so the report cannot tell them apart", h.Name)
		}
		names[h.Name] = true
	}
}
