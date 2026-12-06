// Command proxprobe builds a node pool from sources.yaml, probes it, and writes
// a client subscription plus a mihomo profile.
//
// The pipeline is exposed as separate stages so a slow subscription fetch or a
// probe run can be repeated independently. The bare invocation remains the
// full pipeline for existing callers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kyomufs/proxprobe/internal/merge"
	"github.com/kyomufs/proxprobe/internal/probe"
)

var version = "dev"

const usage = `proxprobe — builds a proxy pool from sources.yaml, probes nodes, and writes a subscription.

Usage:
  proxprobe [flags]                 run the full pipeline (legacy form)
  proxprobe run [flags]             run the full pipeline
  proxprobe build [flags]           fetch, parse and deduplicate nodes
  proxprobe check [flags]           probe the saved node pool
  proxprobe render [flags]          write sub.yaml, report and the core profile
  proxprobe version                 print the version

Stage artifacts live in --state-dir (default $XDG_STATE_HOME/proxprobe):
  build.json                        normalized pool, bound to the config hash
  checked.json                      probe verdicts, bound to the build digest

Flags:
  --config PATH   sources.yaml (default $XDG_CONFIG_HOME/proxprobe/sources.yaml)
  --out DIR       sub.yaml and report.txt (default $XDG_DATA_HOME/proxprobe)
  --check LIST    checks: none, tcp, http (default tcp,http)
  --dedupe MODE   duplicate rule: strict, host, none (default strict)
  --core NAME     mihomo binary (default mihomo)
  --jobs N        concurrent HTTP checks (default 16)
  --dump-raw DIR  save raw subscription bodies to DIR
  --mihomo DIR    write the core profile to DIR/config.yaml
  --state-dir DIR state directory for build.json/checked.json
  --build PATH    build artifact path (default <state-dir>/build.json)
  --checked PATH  checked artifact path (default <state-dir>/checked.json)
  --version       print the version

Exit codes:
  0 — subscription written, at least one node passed
  1 — no live nodes (subscription untouched, report updated)
  2 — startup error: config, flags, core, missing or stale artifact
`

type command string

const (
	cmdRun    command = "run"
	cmdBuild  command = "build"
	cmdCheck  command = "check"
	cmdRender command = "render"
)

type options struct {
	config      string
	out         string
	check       string
	dedupe      string
	core        string
	jobs        int
	dumpRaw     string
	mihomo      string
	stateDir    string
	buildPath   string
	checkedPath string
	version     bool
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cmd, opts, err := parseArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n\n%s", err, usage)
		return 2
	}
	if opts.version {
		fmt.Printf("proxprobe %s\n", version)
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case cmdBuild:
		return buildCommand(ctx, opts)
	case cmdCheck:
		return checkCommand(ctx, opts)
	case cmdRender:
		return renderCommand(ctx, opts)
	default:
		return runCommand(ctx, opts)
	}
}

func parseArgs(args []string) (command, options, error) {
	opts := options{
		config:   defaultConfigPath(),
		out:      defaultDataDir(),
		check:    "tcp,http",
		dedupe:   string(merge.ModeStrict),
		core:     "mihomo",
		jobs:     probe.HTTPJobs,
		stateDir: defaultStateDir(),
	}

	cmd := cmdRun
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "run", "build", "check", "render":
			cmd = command(args[0])
			args = args[1:]
		case "version":
			opts.version = true
			return cmdRun, opts, nil
		case "help":
			return cmdRun, opts, flag.ErrHelp
		default:
			return cmd, opts, fmt.Errorf("unknown command %q", args[0])
		}
	}

	fs := flag.NewFlagSet("proxprobe "+string(cmd), flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.BoolVar(&opts.version, "version", false, "print version")
	fs.StringVar(&opts.stateDir, "state-dir", opts.stateDir, "state directory")
	fs.StringVar(&opts.buildPath, "build", "", "build artifact path")
	fs.StringVar(&opts.checkedPath, "checked", "", "checked artifact path")

	switch cmd {
	case cmdBuild:
		fs.StringVar(&opts.config, "config", opts.config, "path to sources.yaml")
		fs.StringVar(&opts.dedupe, "dedupe", opts.dedupe, "duplicate rule: strict, host, none")
		fs.StringVar(&opts.dumpRaw, "dump-raw", "", "save raw source bodies to this directory")
	case cmdCheck:
		fs.StringVar(&opts.check, "check", opts.check, "checks: none, tcp, http")
		fs.StringVar(&opts.core, "core", opts.core, "core binary name")
		fs.IntVar(&opts.jobs, "jobs", opts.jobs, "HTTP check concurrency")
	case cmdRender:
		fs.StringVar(&opts.out, "out", opts.out, "output directory")
		fs.StringVar(&opts.mihomo, "mihomo", "", "write a core profile (config.yaml) to this directory")
	default:
		fs.StringVar(&opts.config, "config", opts.config, "path to sources.yaml")
		fs.StringVar(&opts.out, "out", opts.out, "output directory")
		fs.StringVar(&opts.check, "check", opts.check, "checks: none, tcp, http")
		fs.StringVar(&opts.dedupe, "dedupe", opts.dedupe, "duplicate rule: strict, host, none")
		fs.StringVar(&opts.core, "core", opts.core, "core binary name")
		fs.IntVar(&opts.jobs, "jobs", opts.jobs, "HTTP check concurrency")
		fs.StringVar(&opts.dumpRaw, "dump-raw", "", "save raw source bodies to this directory")
		fs.StringVar(&opts.mihomo, "mihomo", "", "write a core profile (config.yaml) to this directory")
	}

	if err := fs.Parse(args); err != nil {
		return cmd, options{}, err
	}
	if fs.NArg() > 0 {
		return cmd, options{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if opts.version {
		return cmd, opts, nil
	}
	if opts.stateDir == "" {
		return cmd, options{}, errors.New("--state-dir must not be empty")
	}
	if cmd == cmdBuild || cmd == cmdRun {
		if _, err := merge.ParseMode(opts.dedupe); err != nil {
			return cmd, options{}, err
		}
	}
	if cmd == cmdCheck || cmd == cmdRun {
		if opts.jobs < 1 {
			return cmd, options{}, errors.New("--jobs must be positive")
		}
	}
	return cmd, opts, nil
}

func defaultConfigPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "sources.yaml"
	}
	return filepath.Join(dir, "proxprobe", "sources.yaml")
}

func defaultDataDir() string {
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		return filepath.Join(dir, "proxprobe")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "out"
	}
	return filepath.Join(home, ".local", "share", "proxprobe")
}

func defaultStateDir() string {
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" {
		return filepath.Join(dir, "proxprobe")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "state"
	}
	return filepath.Join(home, ".local", "state", "proxprobe")
}

func buildPath(opts options) string {
	if opts.buildPath != "" {
		return opts.buildPath
	}
	return filepath.Join(opts.stateDir, "build.json")
}

func checkedPath(opts options) string {
	if opts.checkedPath != "" {
		return opts.checkedPath
	}
	return filepath.Join(opts.stateDir, "checked.json")
}

func buildCommand(ctx context.Context, opts options) int {
	build, err := buildStage(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		return buildExit(err)
	}
	path := buildPath(opts)
	if err := saveBuild(path, build); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write %s: %v\n", path, err)
		return 2
	}
	fmt.Printf("%s: %d nodes from %d sources\n", path, len(build.Nodes), len(build.Sources))
	return 0
}

func checkCommand(ctx context.Context, opts options) int {
	build, err := loadBuild(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		return 2
	}
	checked, err := checkStage(ctx, opts, build)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		return 2
	}
	path := checkedPath(opts)
	if err := saveChecked(path, checked); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write %s: %v\n", path, err)
		return 2
	}
	fmt.Printf("%s: checks %s\n", path, strings.Join(checked.Checks, ","))
	return 0
}

func renderCommand(_ context.Context, opts options) int {
	return renderStage(opts)
}

func runCommand(ctx context.Context, opts options) int {
	build, err := buildStage(ctx, opts)
	if err != nil {
		writeBuildReport(opts, build)
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		return buildExit(err)
	}
	if err := saveBuild(buildPath(opts), build); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write %s: %v\n", buildPath(opts), err)
		return 2
	}

	checked, err := checkStage(ctx, opts, build)
	if err != nil {
		writeReportFrom(opts, build, checked, opts.check)
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		return 2
	}
	if err := saveChecked(checkedPath(opts), checked); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write %s: %v\n", checkedPath(opts), err)
		return 2
	}
	return renderStage(opts)
}
