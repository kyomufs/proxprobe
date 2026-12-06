// Package artifact stores the intermediate results of the proxprobe pipeline.
//
// The pipeline used to keep nodes and verdicts in memory from fetching to the
// final profile. Persisting them lets an operator inspect the pool, re-run one
// stage without paying for another, and keep a check result that belongs to an
// exact node set. A checked file therefore carries the digest of the build it
// was produced from; render refuses a mismatch instead of publishing verdicts
// for nodes that no longer exist.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/kyomufs/proxprobe/internal/model"
)

// Schema is the on-disk format version. Bump it when a field changes meaning;
// Load rejects unknown versions instead of guessing.
const Schema = 1

// CheckOrder is the order in which checks are meaningful: a TCP dial decides
// reachability, an HTTP request decides usability. A later check may consume
// only nodes that passed the earlier one.
var CheckOrder = []string{"tcp", "http"}

// Source is one subscription as it was read during build.
type Source struct {
	Index   int    `json:"index"`
	Name    string `json:"name"`
	Format  string `json:"format,omitempty"`
	Nodes   int    `json:"nodes"`
	Skipped int    `json:"skipped"`
	Error   string `json:"error,omitempty"`
	DumpErr string `json:"dump_error,omitempty"`
}

// Build is a normalized, deduplicated node pool plus the facts needed to
// explain where it came from.
type Build struct {
	Schema     int          `json:"schema"`
	CreatedAt  time.Time    `json:"created_at"`
	ConfigPath string       `json:"config_path"`
	ConfigHash string       `json:"config_hash"`
	Dedupe     string       `json:"dedupe"`
	Sources    []Source     `json:"sources"`
	Parsed     int          `json:"parsed"`
	Skipped    int          `json:"skipped"`
	Unique     int          `json:"unique"`
	Duplicates int          `json:"duplicates"`
	Nodes      []model.Node `json:"nodes"`
}

// Digest covers the fields that determine what a check is checking. Paths and
// timestamps deliberately stay out: the same pool copied to another file is
// still the same pool.
func (b Build) Digest() string {
	body, err := json.Marshal(struct {
		Dedupe string       `json:"dedupe"`
		Nodes  []model.Node `json:"nodes"`
	}{Dedupe: b.Dedupe, Nodes: b.Nodes})
	if err != nil {
		// model.Node contains only JSON-safe fields. Reaching this branch means
		// the schema changed in a way that must not silently produce a digest.
		panic(fmt.Sprintf("artifact: marshal build digest: %v", err))
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// Verdict is the outcome of one check for one node.
type Verdict struct {
	OK      bool    `json:"ok"`
	DelayMS float64 `json:"delay_ms,omitempty"`
	Error   string  `json:"error,omitempty"`
}

// Run records what a check did, including a skipped run. In/Out are counts,
// not node lists; the verdict map is the node-level detail.
type Run struct {
	At   time.Time `json:"at"`
	In   int       `json:"in"`
	Out  int       `json:"out"`
	Note string    `json:"note,omitempty"`
}

// Checked belongs to exactly one Build. BuildHash is the stale guard.
type Checked struct {
	Schema    int                           `json:"schema"`
	BuildHash string                        `json:"build_hash"`
	UpdatedAt time.Time                     `json:"updated_at"`
	HostTUN   bool                          `json:"host_tun"`
	Checks    []string                      `json:"checks"`
	Runs      map[string]Run                `json:"runs"`
	Results   map[string]map[string]Verdict `json:"results"`
}

// NewChecked returns an empty state bound to b.
func NewChecked(b Build) Checked {
	return Checked{
		Schema:    Schema,
		BuildHash: b.Digest(),
		UpdatedAt: time.Now().UTC(),
		Runs:      map[string]Run{},
		Results:   map[string]map[string]Verdict{},
	}
}

// ResetFor drops the selected check and every check after it. Re-running tcp
// makes an old http verdict meaningless; keeping it would let a stale result
// outlive the reachability it was measured against.
func (c *Checked) ResetFor(selected []string) {
	rank := map[string]int{}
	for i, name := range CheckOrder {
		rank[name] = i
	}
	first := len(CheckOrder)
	for _, name := range selected {
		if i, ok := rank[name]; ok && i < first {
			first = i
		}
	}
	if first == len(CheckOrder) {
		// "none" means no check is selected: the pool is intentionally unchecked.
		c.Checks = nil
		c.Runs = map[string]Run{}
		c.Results = map[string]map[string]Verdict{}
		return
	}
	for i := first; i < len(CheckOrder); i++ {
		name := CheckOrder[i]
		delete(c.Runs, name)
		delete(c.Results, name)
	}
	c.Checks = keepBefore(c.Checks, first, rank)
}

func keepBefore(names []string, first int, rank map[string]int) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if i, ok := rank[name]; ok && i < first {
			out = append(out, name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return rank[out[i]] < rank[out[j]] })
	return out
}

// AddRun stores a check outcome and keeps Checks in canonical order.
func (c *Checked) AddRun(name string, run Run, results map[string]Verdict) {
	if c.Runs == nil {
		c.Runs = map[string]Run{}
	}
	if c.Results == nil {
		c.Results = map[string]map[string]Verdict{}
	}
	c.Runs[name] = run
	if results != nil {
		c.Results[name] = results
	}
	for _, existing := range c.Checks {
		if existing == name {
			return
		}
	}
	c.Checks = append(c.Checks, name)
	sort.Slice(c.Checks, func(i, j int) bool {
		return rankOf(c.Checks[i]) < rankOf(c.Checks[j])
	})
}

func rankOf(name string) int {
	for i, known := range CheckOrder {
		if known == name {
			return i
		}
	}
	return len(CheckOrder)
}

// Rank returns the canonical position of a check, or len(CheckOrder) when the
// name is unknown.
func Rank(name string) int {
	return rankOf(name)
}

// Eligible reports whether a node survived every check before the given one.
// A skipped check has no verdict and therefore does not exclude anything.
func (c Checked) Eligible(n model.Node, before int) bool {
	for i := 0; i < before && i < len(CheckOrder); i++ {
		if v, ok := c.Results[CheckOrder[i]][n.ID]; ok && !v.OK {
			return false
		}
	}
	return true
}

// NodeVerdict returns the verdict for the last check that actually ran on the
// node. Unchecked means no check produced a verdict at all; failed means at
// least one verdict was negative.
func (c Checked) NodeVerdict(n model.Node) (v Verdict, check string, checked bool, failed bool) {
	for _, name := range CheckOrder {
		got, ok := c.Results[name][n.ID]
		if !ok {
			continue
		}
		checked = true
		v = got
		check = name
		if !got.OK {
			return got, name, true, true
		}
	}
	return v, check, checked, false
}

// Validate rejects a state that belongs to another build.
func (c Checked) Validate(b Build) error {
	if c.Schema != Schema {
		return fmt.Errorf("checked state has schema %d, want %d", c.Schema, Schema)
	}
	if c.BuildHash != b.Digest() {
		return errors.New("checked state belongs to a different build; run the check stage again")
	}
	return nil
}

// SaveBuild writes JSON atomically with 0600: the pool contains credentials.
func SaveBuild(path string, b Build) error {
	b.Schema = Schema
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	return writeJSON(path, b, 0o600)
}

// SaveChecked writes JSON atomically with 0600 for the same reason.
func SaveChecked(path string, c Checked) error {
	c.Schema = Schema
	c.UpdatedAt = time.Now().UTC()
	return writeJSON(path, c, 0o600)
}

// LoadBuild reads and minimally validates a build artifact.
func LoadBuild(path string) (Build, error) {
	var b Build
	if err := readJSON(path, &b); err != nil {
		return b, err
	}
	if b.Schema != Schema {
		return b, fmt.Errorf("build %s has schema %d, want %d", path, b.Schema, Schema)
	}
	if len(b.Nodes) == 0 {
		return b, fmt.Errorf("build %s contains no nodes", path)
	}
	return b, nil
}

// LoadChecked reads a checked artifact. It does not compare the digest; the
// caller decides whether to reset or refuse.
func LoadChecked(path string) (Checked, error) {
	var c Checked
	if err := readJSON(path, &c); err != nil {
		return c, err
	}
	if c.Schema != Schema {
		return c, fmt.Errorf("checked state %s has schema %d, want %d", path, c.Schema, Schema)
	}
	if c.Runs == nil {
		c.Runs = map[string]Run{}
	}
	if c.Results == nil {
		c.Results = map[string]map[string]Verdict{}
	}
	return c, nil
}

func readJSON(path string, dst any) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, src any, mode os.FileMode) error {
	body, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	body = append(body, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
