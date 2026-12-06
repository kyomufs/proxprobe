package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kyomufs/proxprobe/internal/artifact"
	"github.com/kyomufs/proxprobe/internal/detect"
	"github.com/kyomufs/proxprobe/internal/emit"
	"github.com/kyomufs/proxprobe/internal/fetch"
	"github.com/kyomufs/proxprobe/internal/merge"
	"github.com/kyomufs/proxprobe/internal/model"
	"github.com/kyomufs/proxprobe/internal/parse"
	"github.com/kyomufs/proxprobe/internal/probe"
	"github.com/kyomufs/proxprobe/internal/sources"
)

var (
	errAllSources = errors.New("all sources failed")
	errNoNodes    = errors.New("no proxies parsed from sources")
)

// buildStage fetches every source and produces a normalized pool. It keeps the
// partial build on a graceful failure so `run` can still explain what happened.
func buildStage(ctx context.Context, opts options) (artifact.Build, error) {
	build := artifact.Build{Dedupe: opts.dedupe, ConfigPath: opts.config}
	if body, err := os.ReadFile(opts.config); err == nil {
		sum := sha256.Sum256(body)
		build.ConfigHash = hex.EncodeToString(sum[:])
	}

	list, err := sources.Load(opts.config)
	if err != nil {
		return build, err
	}

	fetched := fetch.All(ctx, list, fetch.Options{DumpDir: opts.dumpRaw})
	var groups [][]model.Node
	failed := 0

	for _, r := range fetched {
		stat := artifact.Source{Index: r.Index + 1, Name: r.Source.Name()}
		if r.Err != nil {
			stat.Error = r.Err.Error()
			failed++
			build.Sources = append(build.Sources, stat)
			continue
		}

		format, body := detect.Sniff(r.Body)
		parsed := parseAs(format, body, r.Source.Name())
		stat.Format = string(format)
		stat.Nodes = len(parsed.Nodes)
		stat.Skipped = len(parsed.Skips)
		if r.DumpErr != nil {
			stat.DumpErr = r.DumpErr.Error()
		}
		build.Sources = append(build.Sources, stat)
		build.Parsed += len(parsed.Nodes)
		build.Skipped += len(parsed.Skips)
		groups = append(groups, parsed.Nodes)
	}

	if len(fetched) > 0 && failed == len(fetched) {
		return build, errAllSources
	}

	mode, err := merge.ParseMode(opts.dedupe)
	if err != nil {
		return build, err
	}
	nodes, merged := merge.Merge(groups, mode)
	build.Unique = merged.Unique
	build.Duplicates = merged.Duplicate
	build.Nodes = nodes
	if len(nodes) == 0 {
		return build, errNoNodes
	}
	return build, nil
}

// checkStage probes the saved pool. Results from an earlier check survive only
// while the checks before it are still valid; re-running tcp drops http.
func checkStage(ctx context.Context, opts options, build artifact.Build) (artifact.Checked, error) {
	path := checkedPath(opts)
	state, err := artifact.LoadChecked(path)
	switch {
	case err == nil:
		if err := state.Validate(build); err != nil {
			fmt.Fprintf(os.Stderr, "proxprobe: %v; resetting checks\n", err)
			state = artifact.NewChecked(build)
		}
	case os.IsNotExist(err):
		state = artifact.NewChecked(build)
	default:
		return state, err
	}

	// Resolve the check list before looking for a TUN client. "none" must not
	// start a core or bind an interface: there is nothing to measure.
	checks, err := probe.ParseChecks(opts.check, probe.Options{})
	if err != nil {
		return state, err
	}
	if len(checks) > 0 {
		tun := probe.DetectHostTUN()
		state.HostTUN = tun
		if tun {
			fmt.Fprintln(os.Stderr, "proxprobe: host TUN detected, measurements go through it")
		}
		iface := ""
		if tun {
			iface = probe.DefaultInterface()
			if iface != "" {
				fmt.Fprintf(os.Stderr, "proxprobe: core bound to %s\n", iface)
			}
		}
		checks, err = probe.ParseChecks(opts.check, probe.Options{
			CorePath:      opts.core,
			Jobs:          opts.jobs,
			Progress:      progressToStderr,
			HostTUN:       tun,
			InterfaceName: iface,
		})
		if err != nil {
			return state, err
		}
	}

	selected := make([]string, 0, len(checks))
	for _, c := range checks {
		selected = append(selected, c.Name())
	}
	state.ResetFor(selected)

	for _, c := range checks {
		candidates := eligible(build.Nodes, state, artifact.Rank(c.Name()))
		alive, results, note, err := c.Run(ctx, candidates)
		if err != nil {
			return state, fmt.Errorf("%s check: %w", c.Name(), err)
		}
		if note != "" {
			fmt.Fprintf(os.Stderr, "proxprobe: %s %s\n", c.Name(), note)
		}
		verdicts := make(map[string]artifact.Verdict, len(results))
		for _, r := range results {
			verdicts[r.ID] = artifact.Verdict{OK: r.OK, DelayMS: r.DelayMs, Error: r.Error}
		}
		if len(verdicts) == 0 {
			verdicts = nil
		}
		state.AddRun(c.Name(), artifact.Run{
			At: time.Now().UTC(), In: len(candidates), Out: len(alive), Note: note,
		}, verdicts)
		fmt.Fprintf(os.Stderr, "proxprobe: %s %d/%d\n", c.Name(), len(alive), len(candidates))
	}
	if len(checks) == 0 {
		fmt.Fprintln(os.Stderr, "proxprobe: checks none, pool left unchecked")
	}
	return state, nil
}

func eligible(nodes []model.Node, state artifact.Checked, before int) []model.Node {
	out := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		if state.Eligible(n, before) {
			out = append(out, n)
		}
	}
	return out
}

// renderStage publishes only nodes that survived every verdict recorded for
// them. If no check ran at all, the pool is written unchecked, matching the
// historical --check none behaviour.
func renderStage(opts options) int {
	build, err := loadBuild(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		return 2
	}
	state, err := artifact.LoadChecked(checkedPath(opts))
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "proxprobe: %s is missing; run `proxprobe check` first\n", checkedPath(opts))
		} else {
			fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		}
		return 2
	}
	if err := state.Validate(build); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: %v\n", err)
		return 2
	}

	report := reportFrom(build, state, checksLabel(state))
	fillReportNodes(report, build, state)

	written := aliveNodes(build.Nodes, state)
	if !hasVerdicts(state) {
		written = append([]model.Node(nil), build.Nodes...)
		sortNodesByName(written)
	} else {
		sortAlive(written, state)
	}

	if len(written) == 0 {
		report.Written = 0
		if err := writeReport(opts.out, report); err != nil {
			fmt.Fprintf(os.Stderr, "proxprobe: cannot write report: %v\n", err)
			return 2
		}
		return 1
	}

	// The core profile goes first: if it fails, the previous client
	// subscription stays in place instead of pointing at a stale core.
	if opts.mihomo != "" {
		core, err := emit.Mihomo(written)
		if err != nil {
			if rerr := writeReport(opts.out, report); rerr != nil {
				fmt.Fprintf(os.Stderr, "proxprobe: cannot write report: %v\n", rerr)
			}
			return 2
		}
		corePath := filepath.Join(opts.mihomo, emit.MihomoFile)
		if err := writeAtomic(corePath, core); err != nil {
			fmt.Fprintf(os.Stderr, "proxprobe: cannot write %s: %v\n", corePath, err)
			return 2
		}
		fmt.Printf("%s: %d nodes + DIRECT\n", corePath, len(written))

		manifest, err := emit.RenderManifest(written)
		if err != nil {
			return 2
		}
		manifestPath := filepath.Join(opts.mihomo, emit.ManifestFile)
		if err := writeAtomic(manifestPath, manifest); err != nil {
			fmt.Fprintf(os.Stderr, "proxprobe: cannot write %s: %v\n", manifestPath, err)
			return 2
		}
	}

	body, err := emit.Subscription(written)
	if err != nil {
		return 2
	}
	path := filepath.Join(opts.out, emit.SubFile)
	if err := writeAtomic(path, body); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write %s: %v\n", path, err)
		return 2
	}
	report.Written = len(written)
	if err := writeReport(opts.out, report); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write report: %v\n", err)
		return 2
	}
	fmt.Printf("%s: %d nodes\n", path, len(written))
	return 0
}

func loadBuild(opts options) (artifact.Build, error) {
	path := buildPath(opts)
	build, err := artifact.LoadBuild(path)
	if os.IsNotExist(err) {
		return build, fmt.Errorf("%s is missing; run `proxprobe build` first", path)
	}
	return build, err
}

func saveBuild(path string, build artifact.Build) error {
	build.Unique = len(build.Nodes)
	return artifact.SaveBuild(path, build)
}

func saveChecked(path string, state artifact.Checked) error {
	return artifact.SaveChecked(path, state)
}

func buildExit(err error) int {
	if errors.Is(err, errAllSources) || errors.Is(err, errNoNodes) {
		return 1
	}
	return 2
}

func parseAs(format detect.Format, body []byte, source string) *parse.Result {
	switch format {
	case detect.FormatLinks, detect.FormatLinksB64:
		return parse.Links(body, source)
	case detect.FormatClash:
		return parse.Clash(body, source)
	case detect.FormatXrayBundles:
		return parse.XrayBundles(body, source)
	case detect.FormatXrayConfig:
		return parse.XrayConfig(body, source)
	case detect.FormatSingbox:
		return parse.Singbox(body, source)
	}
	return &parse.Result{}
}

func hasVerdicts(state artifact.Checked) bool {
	for _, results := range state.Results {
		if len(results) > 0 {
			return true
		}
	}
	return false
}

func aliveNodes(nodes []model.Node, state artifact.Checked) []model.Node {
	out := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		_, _, checked, failed := state.NodeVerdict(n)
		if checked && !failed {
			out = append(out, n)
		}
	}
	return out
}

func sortAlive(nodes []model.Node, state artifact.Checked) {
	sort.SliceStable(nodes, func(i, j int) bool {
		vi, _, _, _ := state.NodeVerdict(nodes[i])
		vj, _, _, _ := state.NodeVerdict(nodes[j])
		if vi.OK && vj.OK && vi.DelayMS != vj.DelayMS {
			return vi.DelayMS < vj.DelayMS
		}
		return nodes[i].Name < nodes[j].Name
	})
}

func sortNodesByName(nodes []model.Node) {
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
}

func fillReportNodes(report *emit.Report, build artifact.Build, state artifact.Checked) {
	report.Nodes = make([]emit.ReportNode, 0, len(build.Nodes))
	for _, n := range build.Nodes {
		v, check, checked, failed := state.NodeVerdict(n)
		report.Nodes = append(report.Nodes, emit.ReportNode{
			Name: n.Name, Proto: string(n.Proto), Server: n.Server, Port: n.Port,
			DelayMs: v.DelayMS, OK: checked && !failed, Unchecked: !checked,
			Check: check, Err: v.Error, Source: joinSources(n.Source),
		})
	}
	sort.SliceStable(report.Nodes, func(i, j int) bool {
		if report.Nodes[i].OK != report.Nodes[j].OK {
			return report.Nodes[i].OK
		}
		if report.Nodes[i].OK && report.Nodes[i].DelayMs != report.Nodes[j].DelayMs {
			return report.Nodes[i].DelayMs < report.Nodes[j].DelayMs
		}
		return report.Nodes[i].Name < report.Nodes[j].Name
	})
}

func reportFrom(build artifact.Build, state artifact.Checked, label string) *emit.Report {
	started := build.CreatedAt
	if started.IsZero() {
		started = time.Now()
	}
	report := &emit.Report{
		Started: started, Checks: label, Dedupe: build.Dedupe,
		HostTUN: state.HostTUN, Parsed: build.Parsed, Skipped: build.Skipped,
		Unique: build.Unique, Duplicates: build.Duplicates,
	}
	if !state.UpdatedAt.IsZero() && state.UpdatedAt.After(started) {
		report.Duration = state.UpdatedAt.Sub(started)
	}
	for _, s := range build.Sources {
		report.Sources = append(report.Sources, emit.ReportSource{
			Index: s.Index, Name: s.Name, Format: s.Format,
			Nodes: s.Nodes, Skips: s.Skipped, Err: s.Error, DumpErr: s.DumpErr,
		})
	}
	for _, name := range artifact.CheckOrder {
		if run, ok := state.Runs[name]; ok {
			report.Checked = append(report.Checked, emit.ReportCheck{
				Name: name, In: run.In, Out: run.Out, Note: run.Note,
			})
		}
	}
	return report
}

func checksLabel(state artifact.Checked) string {
	if len(state.Checks) == 0 {
		return "none"
	}
	return strings.Join(state.Checks, ",")
}

func writeBuildReport(opts options, build artifact.Build) {
	if len(build.Sources) == 0 {
		return
	}
	report := reportFrom(build, artifact.Checked{}, opts.check)
	if err := writeReport(opts.out, report); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write report: %v\n", err)
	}
}

func writeReportFrom(opts options, build artifact.Build, state artifact.Checked, label string) {
	if len(build.Sources) == 0 {
		return
	}
	report := reportFrom(build, state, label)
	fillReportNodes(report, build, state)
	if err := writeReport(opts.out, report); err != nil {
		fmt.Fprintf(os.Stderr, "proxprobe: cannot write report: %v\n", err)
	}
}

func joinSources(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return strings.Join(list, ",")
}

func progressToStderr(done, total int) {
	fmt.Fprintf(os.Stderr, "http: checked %d/%d\n", done, total)
}

func writeReport(dir string, report *emit.Report) error {
	path := filepath.Join(dir, emit.ReportFile)
	return writeAtomic(path, emit.RenderReport(*report))
}

// writeAtomic replaces a file via a temporary in the same directory: an
// interrupted run must not leave half a subscription behind.
func writeAtomic(path string, body []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
