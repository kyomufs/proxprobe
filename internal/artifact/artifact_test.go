package artifact

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kyomufs/proxprobe/internal/model"
)

func build(nodes ...model.Node) Build {
	return Build{Schema: Schema, Dedupe: "strict", Nodes: nodes}
}

func TestDigestIgnoresProvenance(t *testing.T) {
	a := build(model.Node{ID: "a", Name: "a"})
	b := build(model.Node{ID: "a", Name: "a"})
	b.ConfigPath = "/other/config.yaml"
	b.CreatedAt = a.CreatedAt.AddDate(1, 0, 0)
	if a.Digest() != b.Digest() {
		t.Fatal("digest must depend on the pool, not on paths or timestamps")
	}
	b.Nodes[0].Name = "renamed"
	if a.Digest() == b.Digest() {
		t.Fatal("digest must change when the pool changes")
	}
}

func TestValidateRejectsAnotherPool(t *testing.T) {
	a := build(model.Node{ID: "a"})
	state := NewChecked(a)
	if err := state.Validate(a); err != nil {
		t.Fatalf("same build rejected: %v", err)
	}
	b := build(model.Node{ID: "b"})
	if err := state.Validate(b); err == nil {
		t.Fatal("a checked state from another build must be rejected")
	}
}

func TestEligibleFollowsEarlierVerdicts(t *testing.T) {
	nodes := []model.Node{{ID: "ok", Name: "ok"}, {ID: "dead", Name: "dead"}}
	state := NewChecked(build(nodes...))
	state.AddRun("tcp", Run{In: 2, Out: 1}, map[string]Verdict{
		"ok":   {OK: true},
		"dead": {OK: false, Error: "refused"},
	})

	if !state.Eligible(nodes[0], Rank("http")) {
		t.Fatal("node that passed tcp must be eligible for http")
	}
	if state.Eligible(nodes[1], Rank("http")) {
		t.Fatal("node that failed tcp must not reach http")
	}

	v, check, checked, failed := state.NodeVerdict(nodes[1])
	if !checked || !failed || check != "tcp" || v.Error != "refused" {
		t.Fatalf("unexpected verdict: %+v %q checked=%v failed=%v", v, check, checked, failed)
	}
}

func TestResetForDropsSelectedAndLaterChecks(t *testing.T) {
	nodes := []model.Node{{ID: "a"}}
	state := NewChecked(build(nodes...))
	state.AddRun("tcp", Run{In: 1, Out: 1}, map[string]Verdict{"a": {OK: true}})
	state.AddRun("http", Run{In: 1, Out: 1}, map[string]Verdict{"a": {OK: true, DelayMS: 12}})

	state.ResetFor([]string{"http"})
	if len(state.Results["tcp"]) != 1 {
		t.Fatal("re-running http must preserve tcp")
	}
	if _, ok := state.Results["http"]; ok {
		t.Fatal("re-running http must drop its old verdict")
	}
	if len(state.Checks) != 1 || state.Checks[0] != "tcp" {
		t.Fatalf("checks after reset: %v", state.Checks)
	}

	state.AddRun("http", Run{In: 1, Out: 1}, map[string]Verdict{"a": {OK: true, DelayMS: 8}})
	state.ResetFor([]string{"tcp"})
	if len(state.Results) != 0 {
		t.Fatal("re-running tcp must drop http too")
	}
	if len(state.Checks) != 0 {
		t.Fatalf("checks after tcp reset: %v", state.Checks)
	}
}

func TestNoneClearsEveryCheck(t *testing.T) {
	state := NewChecked(build(model.Node{ID: "a"}))
	state.AddRun("tcp", Run{In: 1, Out: 1}, map[string]Verdict{"a": {OK: true}})
	state.ResetFor(nil)
	if len(state.Checks) != 0 || len(state.Runs) != 0 || len(state.Results) != 0 {
		t.Fatal("none must leave the pool intentionally unchecked")
	}
}

func TestSaveIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "build.json")
	if err := SaveBuild(path, build(model.Node{ID: "a", Name: "a"})); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("state file mode = %o, want 600", got)
	}
}
