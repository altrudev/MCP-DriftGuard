// Package frequency places MCP servers on a "frequency spectrum".
//
// Every snapshot becomes a Signature: a small vector of named traits (what share
// of its tools read, write, delete, run code, reach the network, touch secrets,
// send messages; whether it requires auth, uses TLS, ...). Cores are fixed,
// versioned standards: a core never learns or strengthens. Each core has a band
// width (how close a server must be to sit in its band) and a ghost margin (the
// ring just outside the band).
//
// Classification:
//
//	in-band  — inside exactly one core's band
//	ghost    — in one core's edge ring ("familiar but off"), or near two cores
//	           at once ("interference")
//	outside  — not compatible with any core
//
// Ghosts that keep landing in the same place are reported as candidate cores:
// a new frequency forming. Candidates are never promoted automatically; a
// human adds them to the core set as a new version.
package frequency

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/altrudev/MCP-DriftGuard/internal/canonical"
)

// Signature is a named-dimension vector. Names keep it readable and diffable.
type Signature map[string]float64

// Trait dimensions taken from tools. Each is the share of tools with the trait.
const (
	DimRead     = "tool.read"
	DimWrite    = "tool.write"
	DimDelete   = "tool.delete"
	DimExec     = "tool.exec"
	DimNetwork  = "tool.network"
	DimFiles    = "tool.files"
	DimSecrets  = "tool.secrets"
	DimMessage  = "tool.message"
	DimExport   = "tool.export"
	DimAuth     = "server.auth"
	DimTLS      = "server.tls"
	DimResource = "server.resources"
	DimPrompts  = "server.prompts"
)

// serverWeight keeps server-level traits from outweighing what the tools do.
const serverWeight = 0.4

// riskFloor: a high-risk trait counts at least this much as soon as one tool
// has it. Otherwise one shell tool among twenty file tools would dilute to
// 0.05 and the server would still look like a file server.
const riskFloor = 0.6

// HighRisk lists the traits whose first appearance is always drift.
var HighRisk = []string{DimExec, DimDelete, DimSecrets, DimNetwork, DimExport}

func isHighRisk(dim string) bool {
	for _, d := range HighRisk {
		if d == dim {
			return true
		}
	}
	return false
}

var traitWords = []struct {
	dim   string
	words []string
}{
	{DimRead, []string{"read", "get", "list", "search", "query", "find", "fetch", "view", "show", "lookup"}},
	{DimWrite, []string{"write", "create", "update", "edit", "set", "put", "save", "upload", "insert", "append", "modify"}},
	{DimDelete, []string{"delete", "remove", "drop", "destroy", "purge", "truncate", "erase", "kill"}},
	{DimExec, []string{"exec", "execute", "run", "shell", "command", "eval", "spawn", "script", "terminal", "bash"}},
	{DimNetwork, []string{"http", "url", "fetch", "download", "browse", "request", "web", "crawl", "scrape"}},
	{DimFiles, []string{"file", "path", "directory", "folder", "dir", "fs"}},
	{DimSecrets, []string{"secret", "token", "password", "credential", "apikey", "api_key", "private_key", "vault"}},
	{DimExport, []string{"export", "dump", "backup", "extract", "bulk", "transfer", "sync", "archive"}},
	{DimMessage, []string{"send", "email", "mail", "message", "post", "notify", "sms", "slack", "publish"}},
}

// FromSnapshot derives a signature. It is deterministic: the same snapshot
// always gives the same signature.
func FromSnapshot(s canonical.Snapshot) Signature {
	sig := Signature{}
	if n := len(s.Tools); n > 0 {
		counts := map[string]float64{}
		for _, t := range s.Tools {
			for dim := range toolTraits(t) {
				counts[dim]++
			}
		}
		for dim, c := range counts {
			v := c / float64(n)
			if isHighRisk(dim) && v < riskFloor {
				v = riskFloor
			}
			sig[dim] = round(v)
		}
	}
	if s.Auth.WWWAuthenticate != "" || s.Auth.ResourceMetadataURL != "" || len(s.Auth.ProtectedResourceMeta) > 0 {
		sig[DimAuth] = serverWeight
	}
	if strings.EqualFold(s.Transport.Scheme, "https") {
		sig[DimTLS] = serverWeight
	}
	if len(s.Resources) > 0 {
		sig[DimResource] = serverWeight
	}
	if len(s.Prompts) > 0 {
		sig[DimPrompts] = serverWeight
	}
	return sig
}

// toolTraits reads a tool's name, description, parameter names and MCP
// annotations (readOnlyHint, destructiveHint, openWorldHint). Annotations are
// the server's own claims; words are a cross-check, so a "read-only" tool
// named delete_all still lights up the delete trait.
func toolTraits(t canonical.Tool) map[string]bool {
	out := map[string]bool{}
	text := words(t.Name + " " + t.Description + " " + strings.Join(paramNames(t.InputSchema), " "))
	for _, tw := range traitWords {
		for _, w := range tw.words {
			if text[w] {
				out[tw.dim] = true
				break
			}
		}
	}
	var ann struct {
		ReadOnly    *bool `json:"readOnlyHint"`
		Destructive *bool `json:"destructiveHint"`
		OpenWorld   *bool `json:"openWorldHint"`
	}
	if len(t.Annotations) > 0 && json.Unmarshal(t.Annotations, &ann) == nil {
		if ann.ReadOnly != nil && *ann.ReadOnly {
			out[DimRead] = true
		}
		if ann.Destructive != nil && *ann.Destructive {
			out[DimDelete] = true
		}
		if ann.OpenWorld != nil && *ann.OpenWorld {
			out[DimNetwork] = true
		}
	}
	return out
}

// words splits on anything that isn't a letter or digit and also splits
// camelCase, so "deleteFile" and "delete_file" both give {delete, file}.
func words(s string) map[string]bool {
	out := map[string]bool{}
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out[strings.ToLower(string(cur))] = true
			cur = cur[:0]
		}
	}
	var prev rune
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			if prev >= 'a' && prev <= 'z' {
				flush()
			}
			cur = append(cur, r)
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			cur = append(cur, r)
		default:
			flush()
		}
		prev = r
	}
	flush()
	return out
}

func paramNames(schema json.RawMessage) []string {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if len(schema) == 0 || json.Unmarshal(schema, &s) != nil {
		return nil
	}
	names := make([]string, 0, len(s.Properties))
	for k := range s.Properties {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Similarity is cosine similarity over the union of dimensions, in [0,1].
func Similarity(a, b Signature) float64 {
	var dot, na, nb float64
	for k, va := range a {
		na += va * va
		dot += va * b[k]
	}
	for _, vb := range b {
		nb += vb * vb
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

// Hash is a commitment to the signature (json sorts map keys, so it's canonical).
func (s Signature) Hash() string {
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Core is a fixed standard.
type Core struct {
	Name        string    `json:"name"`
	Center      Signature `json:"center"`
	Width       float64   `json:"width"`        // min similarity to be in band
	GhostMargin float64   `json:"ghost_margin"` // ring [Width-GhostMargin, Width)
}

// CoreSet is a frozen, versioned set of cores. Change it by publishing a new version.
type CoreSet struct {
	Format  string `json:"format"`
	Version string `json:"version"`
	Cores   []Core `json:"cores"`
}

const CoreSetFormat = "mcpdrift.frequency.cores/v1"

// DefaultCores is the built-in set. It is a starting standard, not learned data.
func DefaultCores() CoreSet {
	const w, m = 0.85, 0.10
	return CoreSet{Format: CoreSetFormat, Version: "builtin-1", Cores: []Core{
		{"read-only-data", Signature{DimRead: 1}, w, m},
		{"file-tools", Signature{DimFiles: 1, DimRead: 0.6, DimWrite: 0.5}, w, m},
		{"web-fetch", Signature{DimNetwork: 1, DimRead: 0.8}, w, m},
		{"code-exec", Signature{DimExec: 1, DimFiles: 0.3}, w, m},
		{"messaging", Signature{DimMessage: 1, DimRead: 0.4}, w, m},
	}}
}

// LoadCores reads a core set file and checks it.
func LoadCores(path string) (CoreSet, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return CoreSet{}, err
	}
	var cs CoreSet
	if err := json.Unmarshal(b, &cs); err != nil {
		return CoreSet{}, fmt.Errorf("cores: %w", err)
	}
	return cs, cs.Validate()
}

func (cs CoreSet) Validate() error {
	if cs.Format != CoreSetFormat {
		return fmt.Errorf("cores: format must be %q", CoreSetFormat)
	}
	if cs.Version == "" || len(cs.Cores) == 0 {
		return fmt.Errorf("cores: version and at least one core are required")
	}
	seen := map[string]bool{}
	for _, c := range cs.Cores {
		if c.Name == "" || seen[c.Name] {
			return fmt.Errorf("cores: empty or duplicate name %q", c.Name)
		}
		seen[c.Name] = true
		if len(c.Center) == 0 || c.Width <= 0 || c.Width > 1 || c.GhostMargin < 0 || c.Width-c.GhostMargin <= 0 {
			return fmt.Errorf("cores: %q needs a center, 0<width<=1 and a margin smaller than width", c.Name)
		}
	}
	return nil
}

type Kind string

const (
	InBand  Kind = "in-band"
	Ghost   Kind = "ghost"
	Outside Kind = "outside"
)

type Result struct {
	Kind   Kind    `json:"kind"`
	Core   string  `json:"core,omitempty"`
	Score  float64 `json:"score"`
	Second string  `json:"second,omitempty"`
	Reason string  `json:"reason"`
}

// Classify places a signature against a core set.
func Classify(sig Signature, cs CoreSet) Result {
	type hit struct {
		c Core
		s float64
	}
	hits := make([]hit, 0, len(cs.Cores))
	for _, c := range cs.Cores {
		hits = append(hits, hit{c, Similarity(sig, c.Center)})
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].s > hits[j].s })
	var inBand, near []hit
	for _, h := range hits {
		if h.s >= h.c.Width {
			inBand = append(inBand, h)
		}
		if h.s >= h.c.Width-h.c.GhostMargin {
			near = append(near, h)
		}
	}
	switch {
	case len(near) >= 2:
		return Result{Ghost, near[0].c.Name, round(near[0].s), near[1].c.Name, "interference: near two cores"}
	case len(inBand) == 1:
		return Result{InBand, inBand[0].c.Name, round(inBand[0].s), "", "within band"}
	case len(near) == 1:
		return Result{Ghost, near[0].c.Name, round(near[0].s), "", "edge ring: familiar but off"}
	case len(hits) == 0 || len(sig) == 0:
		return Result{Outside, "", 0, "", "no signal"}
	}
	return Result{Outside, hits[0].c.Name, round(hits[0].s), "", "incompatible with every core"}
}

// Drift compares a server's baseline frequency with its current one.
type Drift struct {
	Baseline   Result   `json:"baseline"`
	Current    Result   `json:"current"`
	Similarity float64  `json:"similarity"`         // baseline signature vs current signature
	Shifted    bool     `json:"shifted"`            // left its baseline band
	NewRisk    []string `json:"new_risk,omitempty"` // high-risk traits absent from the baseline
	Reason     string   `json:"reason"`
}

func CompareDrift(base, cur Signature, cs CoreSet) Drift {
	b, c := Classify(base, cs), Classify(cur, cs)
	d := Drift{Baseline: b, Current: c, Similarity: round(Similarity(base, cur))}
	for _, dim := range HighRisk {
		if cur[dim] > 0 && base[dim] == 0 {
			d.NewRisk = append(d.NewRisk, dim)
		}
	}
	switch {
	case len(d.NewRisk) > 0:
		d.Shifted, d.Reason = true, "new high-risk trait: "+strings.Join(d.NewRisk, ", ")
	case b.Kind == InBand && c.Kind == InBand && b.Core == c.Core:
		d.Reason = "still in its band"
	case b.Kind == InBand && c.Kind == Ghost && c.Core == b.Core && c.Second == "":
		d.Shifted, d.Reason = true, "drifting to the edge of its band"
	case b.Kind == InBand && c.Kind == InBand:
		d.Shifted, d.Reason = true, "moved into another core's band"
	case b.Kind == InBand:
		d.Shifted, d.Reason = true, "left its band"
	case b.Kind != c.Kind || b.Core != c.Core:
		d.Shifted, d.Reason = true, "frequency changed (baseline was not in band)"
	default:
		d.Reason = "unchanged position (baseline was not in band)"
	}
	return d
}

// Candidate is a cluster of ghosts sitting in the same place: a frequency
// that the core set doesn't have yet.
type Candidate struct {
	Center  Signature `json:"center"`
	Members []string  `json:"members"`
	Near    []string  `json:"near"` // cores these ghosts sit between or beside
}

// Candidates groups ghost signatures whose similarity to a cluster's first
// member is at least tightness, and returns clusters with at least minSize
// members. Deterministic: input order is sorted by ID first.
func Candidates(ids []string, sigs []Signature, cs CoreSet, tightness float64, minSize int) []Candidate {
	type item struct {
		id  string
		sig Signature
		r   Result
	}
	var ghosts []item
	for i := range ids {
		if r := Classify(sigs[i], cs); r.Kind == Ghost {
			ghosts = append(ghosts, item{ids[i], sigs[i], r})
		}
	}
	sort.Slice(ghosts, func(i, j int) bool { return ghosts[i].id < ghosts[j].id })
	used := make([]bool, len(ghosts))
	var out []Candidate
	for i := range ghosts {
		if used[i] {
			continue
		}
		group := []item{ghosts[i]}
		used[i] = true
		for j := i + 1; j < len(ghosts); j++ {
			if !used[j] && Similarity(ghosts[i].sig, ghosts[j].sig) >= tightness {
				group = append(group, ghosts[j])
				used[j] = true
			}
		}
		if len(group) < minSize {
			continue
		}
		c := Candidate{Center: Signature{}}
		near := map[string]bool{}
		for _, g := range group {
			c.Members = append(c.Members, g.id)
			for k, v := range g.sig {
				c.Center[k] += v / float64(len(group))
			}
			near[g.r.Core] = true
			if g.r.Second != "" {
				near[g.r.Second] = true
			}
		}
		for k, v := range c.Center {
			c.Center[k] = round(v)
		}
		for n := range near {
			c.Near = append(c.Near, n)
		}
		sort.Strings(c.Near)
		out = append(out, c)
	}
	return out
}

func round(v float64) float64 { return math.Round(v*10000) / 10000 }
