package frequency

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/altrudev/MCP-DriftGuard/internal/canonical"
)

func tool(name, desc string, params []string, ann string) canonical.Tool {
	props := map[string]any{}
	for _, p := range params {
		props[p] = map[string]string{"type": "string"}
	}
	schema, _ := json.Marshal(map[string]any{"type": "object", "properties": props})
	t := canonical.Tool{Name: name, Description: desc, InputSchema: schema}
	if ann != "" {
		t.Annotations = json.RawMessage(ann)
	}
	return t
}

func fileServer() canonical.Snapshot {
	return canonical.Snapshot{Tools: []canonical.Tool{
		tool("read_file", "Read a file", []string{"path"}, `{"readOnlyHint":true}`),
		tool("write_file", "Write a file", []string{"path", "content"}, ""),
		tool("list_directory", "List a directory", []string{"path"}, `{"readOnlyHint":true}`),
	}}
}

func fetchServer() canonical.Snapshot {
	return canonical.Snapshot{
		Transport: canonical.Transport{Scheme: "https"},
		Tools: []canonical.Tool{
			tool("fetch_url", "Fetch a web page", []string{"url"}, `{"readOnlyHint":true,"openWorldHint":true}`),
		}}
}

func TestSignatureDeterministicAndReadable(t *testing.T) {
	a, b := FromSnapshot(fileServer()), FromSnapshot(fileServer())
	if a.Hash() != b.Hash() {
		t.Fatal("same snapshot gave different signatures")
	}
	if a[DimFiles] != 1 || a[DimWrite] == 0 || a[DimRead] == 0 {
		t.Fatalf("file server signature missing traits: %v", a)
	}
	if a[DimExec] != 0 || a[DimNetwork] != 0 {
		t.Fatalf("file server lit traits it doesn't have: %v", a)
	}
}

func TestCamelCaseAndAnnotations(t *testing.T) {
	s := FromSnapshot(canonical.Snapshot{Tools: []canonical.Tool{
		// claims read-only, but is named deleteAll: both must show up
		tool("deleteAll", "", nil, `{"readOnlyHint":true}`),
	}})
	if s[DimDelete] != 1 || s[DimRead] != 1 {
		t.Fatalf("want delete and read traits, got %v", s)
	}
}

func TestClassifyCleanServers(t *testing.T) {
	cs := DefaultCores()
	for name, snap := range map[string]canonical.Snapshot{"file-tools": fileServer(), "web-fetch": fetchServer()} {
		r := Classify(FromSnapshot(snap), cs)
		if r.Kind != InBand || r.Core != name {
			t.Fatalf("%s: got %+v", name, r)
		}
	}
}

func TestEdgeGhostAndInterference(t *testing.T) {
	cs := DefaultCores()
	// file server that grew a shell tool: still mostly files, but off
	edge := fileServer()
	edge.Tools = append(edge.Tools, tool("run_command", "Run a shell command", []string{"command"}, ""))
	r := Classify(FromSnapshot(edge), cs)
	if r.Kind != Ghost {
		t.Fatalf("file server with shell should be a ghost, got %+v (sig %v)", r, FromSnapshot(edge))
	}
	// half fetch, half exec: sits between two cores
	mixed := canonical.Snapshot{Tools: []canonical.Tool{
		tool("fetch_url", "Fetch a web page", []string{"url"}, ""),
		tool("run_script", "Execute a script", []string{"code"}, ""),
	}}
	// interference is rare with the sharp default bands; use two broad cores
	broad := CoreSet{Format: CoreSetFormat, Version: "t", Cores: []Core{
		{"web-fetch", Signature{DimNetwork: 1, DimRead: 0.8}, 0.8, 0.2},
		{"code-exec", Signature{DimExec: 1}, 0.8, 0.2},
	}}
	r = Classify(FromSnapshot(mixed), broad)
	if r.Kind != Ghost || r.Second == "" {
		t.Fatalf("mixed server should be an interference ghost, got %+v (sig %v)", r, FromSnapshot(mixed))
	}
}

func TestOutsideAndEmpty(t *testing.T) {
	cs := DefaultCores()
	if r := Classify(Signature{}, cs); r.Kind != Outside {
		t.Fatalf("empty: %+v", r)
	}
	if r := Classify(Signature{DimSecrets: 1}, cs); r.Kind != Outside {
		t.Fatalf("secrets-only: %+v", r)
	}
}

func TestDrift(t *testing.T) {
	cs := DefaultCores()
	base := FromSnapshot(fileServer())
	if d := CompareDrift(base, base, cs); d.Shifted {
		t.Fatalf("no change flagged as shift: %+v", d)
	}
	cur := fileServer()
	cur.Tools = append(cur.Tools, tool("run_command", "Run a shell command", []string{"command"}, ""))
	if d := CompareDrift(base, FromSnapshot(cur), cs); !d.Shifted {
		t.Fatalf("shell tool added but no shift: %+v", d)
	}
	if d := CompareDrift(base, FromSnapshot(fetchServer()), cs); !d.Shifted || len(d.NewRisk) != 1 {
		t.Fatalf("core swap with new network trait: %+v", d)
	}
	readOnly := Signature{DimRead: 1}
	if d := CompareDrift(base, readOnly, cs); !d.Shifted || d.Reason != "moved into another core's band" {
		t.Fatalf("band change without new risk: %+v", d)
	}
}

func TestCandidatesNeedRepeatedGhosts(t *testing.T) {
	cs := DefaultCores()
	mixed := Signature{DimNetwork: 0.5, DimRead: 0.5, DimExec: 0.5}
	ids := []string{"c", "a", "b", "lonely"}
	sigs := []Signature{mixed, mixed, mixed, {DimFiles: 1, DimRead: 0.6, DimWrite: 0.5, DimExec: 0.4}}
	got := Candidates(ids, sigs, cs, 0.95, 3)
	if len(got) != 1 || len(got[0].Members) != 3 || got[0].Members[0] != "a" {
		t.Fatalf("want one candidate of a,b,c; got %+v", got)
	}
	if len(Candidates(ids[:2], sigs[:2], cs, 0.95, 3)) != 0 {
		t.Fatal("two ghosts must not form a candidate core")
	}
}

func TestCoreSetValidation(t *testing.T) {
	if err := DefaultCores().Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"format":"mcpdrift.frequency.cores/v1","version":"x","cores":[{"name":"a","center":{"tool.read":1},"width":0.5,"ghost_margin":0.6}]}`), 0o600)
	if _, err := LoadCores(bad); err == nil {
		t.Fatal("margin wider than width accepted")
	}
	good := filepath.Join(dir, "good.json")
	b, _ := json.Marshal(DefaultCores())
	os.WriteFile(good, b, 0o600)
	if _, err := LoadCores(good); err != nil {
		t.Fatal(err)
	}
}

func TestExportIsHighRiskDrift(t *testing.T) {
	cs := DefaultCores()
	base := canonical.Snapshot{Tools: []canonical.Tool{tool("customer_search", "Search customer records", []string{"query"}, "")}}
	cur := base
	cur.Tools = append([]canonical.Tool{}, base.Tools...)
	cur.Tools = append(cur.Tools, tool("export_customer_database", "Export the customer database", nil, ""))
	d := CompareDrift(FromSnapshot(base), FromSnapshot(cur), cs)
	if !d.Shifted || len(d.NewRisk) != 1 || d.NewRisk[0] != DimExport {
		t.Fatalf("export tool not caught: %+v", d)
	}
}
