//go:build stacks

// Package stacks runs the agent's discovery, backup, quick and full restore test against a
// docker compose project that is already up (STACK=<compose project name>). See run.sh.
package stacks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/backup"
	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func TestStack(t *testing.T) {
	ctx := context.Background()
	stack := os.Getenv("STACK")
	state.EtcDir, state.VarDir = t.TempDir(), t.TempDir()
	cs, _ := docker.List(ctx)
	mine := map[string]bool{}
	for _, c := range cs {
		if strings.HasPrefix(c.Name, stack+"-") || strings.HasPrefix(c.Name, stack+"_") || c.Labels["com.docker.compose.project"] == stack {
			mine[c.Name] = true
		}
	}
	// db-logins in the stack's folder: "container user password" lines, what the owner
	// would give with `mansur db-login`
	for _, c := range cs {
		if !mine[c.Name] {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(c.Labels["com.docker.compose.project.working_dir"], "db-logins"))
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) == 3 && f[0] == c.Name {
				if err := state.SaveDBLogin(f[0], f[1], f[2]); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// stacks without compose (run.sh: up.sh, down.sh): containers of other runtimes by name,
	// "host" for databases on the server itself; db-logins by `mansur db-login` key
	dir := os.Getenv("STACK_DIR")
	for _, name := range lines(filepath.Join(dir, "containers")) {
		mine[name] = true
	}
	for _, line := range lines(filepath.Join(dir, "db-logins")) {
		if f := strings.Fields(line); len(f) == 3 {
			if f[1] == "-" {
				f[1] = ""
			}
			if err := state.SaveDBLogin(f[0], f[1], f[2]); err != nil {
				t.Fatal(err)
			}
		}
	}
	all, notes := backup.Discover(ctx)
	var srcs []protocol.Source
	for _, s := range all {
		onHost := stack == "host" && s.Container == "" && (s.Port != 0 || s.Path != "") && s.Kind != protocol.SourcePath && s.Kind != protocol.SourceVolume && s.Kind != protocol.SourceSQLite
		if mine[s.Container] || onHost || (s.Kind == protocol.SourcePath && strings.Contains(s.Path, "stacks/"+stack)) {
			srcs = append(srcs, s)
		}
	}
	// folders that hold the databases' own files: backed up, but without those files
	paths := lines(filepath.Join(dir, "paths"))
	for _, p := range paths {
		srcs = append(srcs, protocol.Source{Kind: protocol.SourcePath, Path: p})
	}
	out := map[string]any{"stack": stack, "notes": notes}
	var lines []string
	for _, s := range srcs {
		lines = append(lines, fmt.Sprintf("%s user=%q db=%q ver=%q img=%q", s.Key(), s.User, s.Database, s.Version, s.Image))
	}
	out["sources"] = lines
	cfg := protocol.BackupConfig{Enabled: true, Confirmed: true, Repository: t.TempDir() + "/repo", Sources: srcs}
	res, qt := backup.RunVerified(ctx, cfg, "test")
	out["backup_ok"], out["backup_err"], out["missing"], out["backup_mb"] = res.OK, res.Error, res.Missing, res.BytesTotal>>20
	out["quick_ok"], out["quick_err"], out["quick_dbs"], out["quick_tables"], out["quick_rows"] = qt.OK, qt.Error, qt.Databases, qt.TablesChecked, qt.RowsChecked
	if res.SnapshotID != "" {
		rt := backup.RestoreTest(ctx, cfg, res.BytesTotal)
		out["full_ok"], out["full_err"], out["full_dbs"], out["full_tables"], out["full_rows"] = rt.OK, rt.Error, rt.Databases, rt.TablesChecked, rt.RowsChecked
	}
	if len(paths) > 0 && res.SnapshotID != "" {
		out["raw_db_files_in_backup"] = rawFiles(ctx, t, cfg, res.SnapshotID, paths)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println("RESULT " + string(b))
	if len(srcs) == 0 {
		t.Error("nothing discovered")
	}
	if !res.OK || out["full_ok"] != true {
		t.Errorf("backup %v (%s), full restore test %v (%v)", res.OK, res.Error, out["full_ok"], out["full_err"])
	}
	if n, _ := out["raw_db_files_in_backup"].([]string); len(n) > 0 {
		t.Errorf("the databases' own files went into the backup: %v", n)
	}
}

func lines(file string) []string {
	b, _ := os.ReadFile(file)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// rawFiles restores the snapshot's copy of paths and lists the database files found there
// (PG_VERSION, ibdata1, dump.rdb): the dump stands for them, they must be excluded.
func rawFiles(ctx context.Context, t *testing.T, cfg protocol.BackupConfig, snap string, paths []string) []string {
	r, err := backup.NewRestic(cfg)
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := r.Restore(ctx, snap, target, paths...); err != nil {
		t.Fatal(err)
	}
	var found []string
	kept := false
	_ = filepath.WalkDir(target, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			switch d.Name() {
			case "PG_VERSION", "ibdata1", "dump.rdb", "WiredTiger":
				found = append(found, strings.TrimPrefix(p, target))
			case "mansur-keep.txt":
				kept = true
			}
		}
		return nil
	})
	if !kept {
		t.Error("the other files of those folders are not in the backup either")
	}
	return found
}
