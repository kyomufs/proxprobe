package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseArgsKeepsLegacyInvocation(t *testing.T) {
	cmd, opts, err := parseArgs([]string{"--check", "tcp", "--dedupe", "host", "--jobs", "4"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd != cmdRun || opts.check != "tcp" || opts.dedupe != "host" || opts.jobs != 4 {
		t.Fatalf("unexpected parse: %s %+v", cmd, opts)
	}
}

func TestParseArgsCommands(t *testing.T) {
	cases := []struct {
		args []string
		want command
	}{
		{[]string{"build", "--config", "x.yaml"}, cmdBuild},
		{[]string{"check", "--check", "http"}, cmdCheck},
		{[]string{"render", "--out", "o"}, cmdRender},
		{[]string{"run"}, cmdRun},
	}
	for _, tc := range cases {
		cmd, _, err := parseArgs(tc.args)
		if err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if cmd != tc.want {
			t.Fatalf("%v: command = %s, want %s", tc.args, cmd, tc.want)
		}
	}
	if _, _, err := parseArgs([]string{"build", "stray"}); err == nil {
		t.Fatal("a positional argument must be rejected")
	}
	if _, _, err := parseArgs([]string{"nope"}); err == nil {
		t.Fatal("an unknown command must be rejected")
	}
}

func TestStagedBuildCheckNoneRender(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	out := filepath.Join(dir, "out")
	build := filepath.Join(state, "build.json")
	checked := filepath.Join(state, "checked.json")
	config := filepath.Join(dir, "sources.yaml")

	fixture, err := filepath.Abs("../../internal/testdata/pro1link-clash.yaml")
	if err != nil {
		t.Fatal(err)
	}
	body := "sources:\n  - id: fixture\n    path: " + fixture + "\n"
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"build", "--config", config, "--state-dir", state, "--build", build}); code != 0 {
		t.Fatalf("build exit = %d", code)
	}
	if code := run([]string{"check", "--check", "none", "--state-dir", state, "--build", build, "--checked", checked}); code != 0 {
		t.Fatalf("check exit = %d", code)
	}
	if code := run([]string{"render", "--out", out, "--state-dir", state, "--build", build, "--checked", checked}); code != 0 {
		t.Fatalf("render exit = %d", code)
	}

	report, err := os.ReadFile(filepath.Join(out, "report.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), "unchecked") {
		t.Fatalf("report does not explain the unchecked pool:\n%s", report)
	}
	sub, err := os.ReadFile(filepath.Join(out, "sub.yaml"))
	if err != nil || len(sub) == 0 {
		t.Fatalf("subscription not written: %v", err)
	}
	info, err := os.Stat(build)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("build artifact mode = %o", info.Mode().Perm())
	}
}
