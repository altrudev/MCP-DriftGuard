package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/altrudev/MCP-DriftGuard/internal/canonical"
	"github.com/altrudev/MCP-DriftGuard/internal/frequency"
)

// frequencyCmd places snapshots on the frequency spectrum.
//
//	mcpdrift frequency [flags] FILE...          classify snapshots/baselines
//	mcpdrift frequency --baseline B FILE        drift of one server vs its baseline
//	mcpdrift frequency --print-cores            write the built-in core set (to freeze or edit)
//
// FILE is a snapshot (mcpdrift inspect --format json) or a baseline artifact.
// Exit: 0 all in band / no shift, 1 ghost found, 2 outside or shifted, 3 error.
func frequencyCmd(args []string) int {
	fs := flag.NewFlagSet("frequency", flag.ContinueOnError)
	coresPath := fs.String("cores", "", "core set JSON (default: built-in set)")
	format := fs.String("format", "text", "text or json")
	basePath := fs.String("baseline", "", "baseline artifact or snapshot to measure drift against")
	minCluster := fs.Int("min-cluster", 3, "ghosts needed in one place to report a candidate core")
	tightness := fs.Float64("tightness", 0.95, "similarity for ghosts to count as the same place")
	printCores := fs.Bool("print-cores", false, "print the built-in core set and exit")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if *format != "text" && *format != "json" {
		return fail(errors.New("format must be text or json"), 3)
	}
	if *printCores {
		return writeJSON(os.Stdout, frequency.DefaultCores())
	}
	cs := frequency.DefaultCores()
	if *coresPath != "" {
		var err error
		if cs, err = frequency.LoadCores(*coresPath); err != nil {
			return fail(err, 3)
		}
	}
	if fs.NArg() == 0 {
		return fail(errors.New("frequency needs at least one snapshot or baseline file"), 3)
	}

	if *basePath != "" {
		if fs.NArg() != 1 {
			return fail(errors.New("--baseline compares exactly one current file"), 3)
		}
		base, err := loadSnapshotFile(*basePath)
		if err != nil {
			return fail(err, 3)
		}
		cur, err := loadSnapshotFile(fs.Arg(0))
		if err != nil {
			return fail(err, 3)
		}
		d := frequency.CompareDrift(frequency.FromSnapshot(base), frequency.FromSnapshot(cur), cs)
		out := struct {
			Format   string          `json:"format"`
			Cores    string          `json:"cores"`
			Endpoint string          `json:"endpoint,omitempty"`
			Drift    frequency.Drift `json:"drift"`
		}{"mcpdrift.frequency.drift/v1", cs.Version, cur.Endpoint, d}
		if *format == "json" {
			if code := writeJSON(os.Stdout, out); code != 0 {
				return code
			}
		} else {
			fmt.Printf("cores %s\n", cs.Version)
			fmt.Printf("baseline  %-8s %-16s %.3f\n", d.Baseline.Kind, d.Baseline.Core, d.Baseline.Score)
			fmt.Printf("current   %-8s %-16s %.3f\n", d.Current.Kind, d.Current.Core, d.Current.Score)
			fmt.Printf("signature similarity %.3f — %s\n", d.Similarity, d.Reason)
		}
		if d.Shifted {
			return 2
		}
		return 0
	}

	type row struct {
		File      string              `json:"file"`
		Endpoint  string              `json:"endpoint,omitempty"`
		Signature frequency.Signature `json:"signature"`
		SigHash   string              `json:"signature_hash"`
		Result    frequency.Result    `json:"result"`
	}
	var rows []row
	var ids []string
	var sigs []frequency.Signature
	for _, f := range fs.Args() {
		s, err := loadSnapshotFile(f)
		if err != nil {
			return fail(fmt.Errorf("%s: %w", f, err), 3)
		}
		sig := frequency.FromSnapshot(s)
		rows = append(rows, row{f, s.Endpoint, sig, sig.Hash(), frequency.Classify(sig, cs)})
		ids, sigs = append(ids, f), append(sigs, sig)
	}
	cands := frequency.Candidates(ids, sigs, cs, *tightness, *minCluster)

	code := 0
	for _, r := range rows {
		switch r.Result.Kind {
		case frequency.Ghost:
			code = max(code, 1)
		case frequency.Outside:
			code = 2
		}
	}
	if *format == "json" {
		out := struct {
			Format     string                `json:"format"`
			Cores      string                `json:"cores"`
			Servers    []row                 `json:"servers"`
			Candidates []frequency.Candidate `json:"candidate_cores"`
		}{"mcpdrift.frequency.report/v1", cs.Version, rows, cands}
		if c := writeJSON(os.Stdout, out); c != 0 {
			return c
		}
		return code
	}
	fmt.Printf("cores %s\n", cs.Version)
	for _, r := range rows {
		extra := r.Result.Reason
		if r.Result.Second != "" {
			extra += " (" + r.Result.Core + " + " + r.Result.Second + ")"
		}
		fmt.Printf("%-8s %-16s %.3f  %s  — %s\n", r.Result.Kind, r.Result.Core, r.Result.Score, r.File, extra)
		fmt.Printf("         %s\n", sigLine(r.Signature))
	}
	for i, c := range cands {
		fmt.Printf("candidate core %d: %d ghosts near %s — %s\n", i+1, len(c.Members), strings.Join(c.Near, ", "), sigLine(c.Center))
	}
	return code
}

// loadSnapshotFile accepts a bare snapshot or a baseline artifact.
func loadSnapshotFile(path string) (canonical.Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return canonical.Snapshot{}, err
	}
	var probe struct {
		Snapshot *canonical.Snapshot `json:"snapshot"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return canonical.Snapshot{}, err
	}
	if probe.Snapshot != nil {
		return *probe.Snapshot, nil
	}
	var s canonical.Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return canonical.Snapshot{}, err
	}
	return s, nil
}

func sigLine(s frequency.Signature) string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%.2f", k, s[k]))
	}
	return strings.Join(parts, " ")
}

func writeJSON(w io.Writer, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fail(err, 3)
	}
	fmt.Fprintln(w, string(b))
	return 0
}
