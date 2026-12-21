package backup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// ResticBin is the pinned restic installed by install.sh (ADR-003).
var ResticBin = "/usr/local/lib/mansur/restic"

func resticPath() string {
	if _, err := os.Stat(ResticBin); err == nil {
		return ResticBin
	}
	return "restic"
}

type Restic struct {
	Repo, Password, AccessKey, SecretKey, Region string
}

func NewRestic(cfg protocol.BackupConfig) (*Restic, error) {
	pw, err := state.ResticPassword()
	if err != nil {
		return nil, err
	}
	return &Restic{Repo: cfg.Repository, Password: pw, AccessKey: cfg.S3AccessKeyID, SecretKey: cfg.S3SecretAccessKey, Region: cfg.S3Region}, nil
}

// Interactive runs restic for a person at the terminal (`mansur backup restic …`): the
// repository, storage keys and the encryption key come from the agent, so they never end
// up in the shell history. Normal priority: someone is waiting for it.
func (r *Restic) Interactive(ctx context.Context, args ...string) error {
	c := r.cmd(ctx, args...)
	c.Path, c.Args = resticPath(), append([]string{resticPath()}, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

// cmd runs restic with low CPU and IO priority (tech doc 4.4: nice + ionice).
func (r *Restic) cmd(ctx context.Context, args ...string) *exec.Cmd {
	bin := resticPath()
	full := append([]string{bin}, args...)
	if sys.Has("ionice") {
		full = append([]string{"ionice", "-c2", "-n7"}, full...)
	}
	if sys.Has("nice") {
		full = append([]string{"nice", "-n", "10"}, full...)
	}
	c := exec.CommandContext(ctx, full[0], full[1:]...)
	c.Env = append(os.Environ(),
		"RESTIC_REPOSITORY="+r.Repo, "RESTIC_PASSWORD="+r.Password,
		"AWS_ACCESS_KEY_ID="+r.AccessKey, "AWS_SECRET_ACCESS_KEY="+r.SecretKey,
		"RESTIC_CACHE_DIR="+filepath.Join(state.VarDir, "restic-cache"))
	if r.Region != "" {
		c.Env = append(c.Env, "AWS_DEFAULT_REGION="+r.Region)
	}
	return c
}

func (r *Restic) run(ctx context.Context, args ...string) (string, error) {
	c := r.cmd(ctx, args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return out.String(), fmt.Errorf("restic %s: %w: %s", args[0], err, sys.Tail(strings.TrimSpace(errb.String()), 600))
	}
	return out.String(), nil
}

// Init creates the repository if it does not exist yet.
func (r *Restic) Init(ctx context.Context) error {
	if _, err := r.run(ctx, "cat", "config"); err == nil {
		return nil
	}
	_, err := r.run(ctx, "init")
	return err
}

type summary struct {
	MessageType         string `json:"message_type"`
	SnapshotID          string `json:"snapshot_id"`
	DataAdded           int64  `json:"data_added"`
	TotalBytesProcessed int64  `json:"total_bytes_processed"`
}

func (r *Restic) Backup(ctx context.Context, paths, excludes []string, tags []string) (summary, error) {
	args := []string{"backup", "--json", "--one-file-system=false", "--exclude-caches"}
	for _, e := range excludes {
		args = append(args, "--exclude", e)
	}
	for _, t := range tags {
		args = append(args, "--tag", t)
	}
	args = append(args, paths...)
	out, err := r.run(ctx, args...)
	var s summary
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m summary
		if json.Unmarshal(sc.Bytes(), &m) == nil && m.MessageType == "summary" {
			s = m
		}
	}
	if err != nil {
		return s, err
	}
	if s.SnapshotID == "" {
		return s, errors.New("restic: no snapshot in output")
	}
	return s, nil
}

func (r *Restic) Snapshots(ctx context.Context) ([]protocol.Snapshot, error) {
	out, err := r.run(ctx, "snapshots", "--json", "--tag", "mansur")
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ShortID string    `json:"short_id"`
		ID      string    `json:"id"`
		Time    time.Time `json:"time"`
		Paths   []string  `json:"paths"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, err
	}
	res := make([]protocol.Snapshot, 0, len(raw))
	for _, s := range raw {
		res = append(res, protocol.Snapshot{ID: s.ID, Time: s.Time, Paths: s.Paths})
	}
	return res, nil
}

func (r *Restic) Restore(ctx context.Context, snapshot, target string, includes ...string) error {
	args := []string{"restore", snapshot, "--target", target}
	for _, inc := range includes {
		if inc != "" {
			args = append(args, "--include", inc)
		}
	}
	_, err := r.run(ctx, args...)
	return err
}

// Check verifies the repository structure and reads percent% of the pack files.
func (r *Restic) Check(ctx context.Context, percent int) error {
	args := []string{"check"}
	if percent > 0 {
		args = append(args, fmt.Sprintf("--read-data-subset=%d%%", min(percent, 100)))
	}
	_, err := r.run(ctx, args...)
	return err
}

func (r *Restic) Forget(ctx context.Context, keep protocol.Retention) error {
	args := []string{"forget", "--prune", "--tag", "mansur", "--group-by", "host,tags"}
	add := func(flag string, n int) {
		if n > 0 {
			args = append(args, flag, fmt.Sprint(n))
		}
	}
	add("--keep-hourly", keep.Hourly)
	add("--keep-daily", keep.Daily)
	add("--keep-weekly", keep.Weekly)
	add("--keep-monthly", keep.Monthly)
	if len(args) == 5 {
		return nil
	}
	_, err := r.run(ctx, args...)
	return err
}

// ---------------------------------------------------------------------------

// StagingDir holds fresh database dumps during a backup.
func StagingDir() string { return filepath.Join(state.VarDir, "dumps") }

// Run performs one backup: dump databases, then one restic snapshot of dumps + files + configs.
func Run(ctx context.Context, cfg protocol.BackupConfig, trigger string) protocol.BackupResult {
	res, _ := run(ctx, cfg, trigger, false)
	return res
}

// RunVerified is Run plus the quick restore test: each fresh dump is loaded into a
// throwaway container before it is uploaded (no download from storage), and after the
// upload restic check reads cfg.CheckDataPercent of the repository data.
func RunVerified(ctx context.Context, cfg protocol.BackupConfig, trigger string) (protocol.BackupResult, protocol.RestoreTestResult) {
	return run(ctx, cfg, trigger, true)
}

func run(ctx context.Context, cfg protocol.BackupConfig, trigger string, verify bool) (protocol.BackupResult, protocol.RestoreTestResult) {
	res := protocol.BackupResult{StartedAt: time.Now().UTC(), Trigger: trigger}
	rt := protocol.RestoreTestResult{Kind: protocol.RestoreTestQuick}
	rtStart := time.Now()
	var rtProblems []string
	fail := func(err error) (protocol.BackupResult, protocol.RestoreTestResult) {
		res.FinishedAt = time.Now().UTC()
		res.Error = err.Error()
		rt.Error = "бэкап не удался: " + err.Error()
		return res, rt
	}
	r, err := NewRestic(cfg)
	if err != nil {
		return fail(err)
	}
	if err := r.Init(ctx); err != nil {
		return fail(err)
	}
	staging := StagingDir()
	_ = os.RemoveAll(staging)
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return fail(err)
	}
	defer os.RemoveAll(staging)

	paths := []string{staging}
	var dumpErrs []string
	var dumped []protocol.Source
	failed := map[string]bool{}
	for _, s := range cfg.Sources {
		res.Sources = append(res.Sources, s.Key())
		switch s.Kind {
		case protocol.SourcePath, protocol.SourceVolume, protocol.SourceSQLite:
			if _, err := os.Stat(s.Path); err == nil {
				paths = append(paths, s.Path)
			} else {
				res.Missing = append(res.Missing, s.Path)
			}
		default:
			err := Dump(ctx, s, staging)
			if err != nil {
				dumpErrs = append(dumpErrs, fmt.Sprintf("%s: %v", sourceLabel(s), err))
				failed[loginKey(s)] = true // its raw files stay in the file backup: better than nothing
			} else {
				dumped = append(dumped, s)
			}
			if err == nil && verify {
				if err := verifyDump(ctx, s, filepath.Join(staging, DumpFileName(s)), &rt); err != nil {
					rtProblems = append(rtProblems, fmt.Sprintf("%s: %v", sourceLabel(s), err))
				}
			}
		}
	}
	excludes := append(append([]string{}, DefaultExcludes...), cfg.Excludes...)
	// the raw files of every dumped server, in a container or on the host (one server, many
	// databases: asked once)
	asked := map[string]bool{}
	for _, s := range dumped {
		if k := loginKey(s); !failed[k] && !asked[k] {
			asked[k] = true
			excludes = append(excludes, dataDirOrDefault(ctx, s)...)
		}
	}
	// SQLite files in the backed-up paths: a consistent copy next to the dumps
	skip := func(p string) bool {
		return excluded(p, excludes) || p == state.VarDir || strings.HasPrefix(p, state.VarDir+"/")
	}
	for _, f := range findSQLite(ctx, paths[1:], skip) {
		dst := filepath.Join(staging, sqliteDir, f)
		if err := copySQLite(ctx, f, dst); err != nil {
			if errors.Is(err, errSQLiteBusy) {
				slog.Warn("sqlite copy skipped, the file itself is backed up", "path", f, "err", err)
			} else {
				dumpErrs = append(dumpErrs, fmt.Sprintf("SQLite %s: %v", f, err))
			}
			continue
		}
		if verify {
			if err := verifySQLiteInto(ctx, dst, &rt); err != nil {
				rtProblems = append(rtProblems, fmt.Sprintf("SQLite %s: %v", f, err))
			}
		}
	}
	for _, p := range ConfigPaths {
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	sum, err := r.Backup(ctx, paths, excludes, []string{"mansur", trigger})
	res.FinishedAt = time.Now().UTC()
	res.SnapshotID, res.BytesAdded, res.BytesTotal = sum.SnapshotID, sum.DataAdded, sum.TotalBytesProcessed
	if err != nil {
		return fail(err)
	}
	if size, err := r.RepoSize(ctx); err == nil {
		res.RepoBytes = size
	}
	rt.SnapshotID = res.SnapshotID
	if verify {
		if err := r.Check(ctx, cfg.CheckDataPercent); err != nil {
			rtProblems = append(rtProblems, "проверка целостности хранилища: "+err.Error())
		} else {
			rt.DataChecked = cfg.CheckDataPercent
		}
		rt.DurationS = int(time.Since(rtStart).Seconds())
		if len(rtProblems) > 0 {
			rt.Error = strings.Join(rtProblems, "; ")
		} else {
			rt.OK = len(dumpErrs) == 0
		}
	}
	if len(dumpErrs) > 0 {
		// files are saved, but a database is not: this is a failed backup for the user
		res.Error = "не удалось сделать дамп: " + strings.Join(dumpErrs, "; ")
		if rt.Error == "" {
			rt.Error = res.Error
		}
		return res, rt
	}
	res.OK = true
	return res, rt
}

// RepoSize returns the repository size in storage (deduplicated, compressed).
func (r *Restic) RepoSize(ctx context.Context) (int64, error) {
	out, err := r.run(ctx, "stats", "--mode", "raw-data", "--json")
	if err != nil {
		return 0, err
	}
	var st struct {
		TotalSize int64 `json:"total_size"`
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		return 0, err
	}
	return st.TotalSize, nil
}

// snapshotID: the short or full id restic prints. The id comes in a command and goes to
// restic as an argument, so nothing but an id may pass.
var snapshotID = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// Restore restores a snapshot next to current data, never on top (tech doc 5.6).
func Restore(ctx context.Context, cfg protocol.BackupConfig, a protocol.RestoreArgs) (string, error) {
	if !snapshotID.MatchString(a.SnapshotID) {
		return "", errors.New("snapshot_id must be a restic snapshot id")
	}
	target := filepath.Join(state.VarDir, "restore", a.SnapshotID+"-"+time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(target, 0o700); err != nil {
		return "", err
	}
	r, err := NewRestic(cfg)
	if err != nil {
		return "", err
	}
	includes := []string{a.Include}
	if a.Include != "" {
		// the consistent SQLite copies of what is restored
		includes = append(includes, filepath.Join(StagingDir(), sqliteDir, a.Include))
	}
	if err := r.Restore(ctx, a.SnapshotID, target, includes...); err != nil {
		return target, err
	}
	useSQLiteCopies(target)
	return target, nil
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, s)
}
