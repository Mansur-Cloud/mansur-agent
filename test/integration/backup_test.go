//go:build integration

package integration

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/backup"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// Needs the environment from run.sh: container mansur-it-db and S3 on 127.0.0.1:9000.
// Override the repository with MANSUR_IT_REPO (e.g. rest:http://127.0.0.1:8000/it) when S3 is not available.
func TestBackupRestoreTestRestore(t *testing.T) {
	ctx := context.Background()
	state.EtcDir, state.VarDir = t.TempDir(), t.TempDir()
	repo := os.Getenv("MANSUR_IT_REPO")
	if repo == "" {
		repo = "s3:http://127.0.0.1:9000/mansur-it/a1/s1"
	}
	sources := backup.Discover(ctx)
	var pg *protocol.Source
	for i, s := range sources {
		if s.Kind == protocol.SourcePostgres && s.Container == "mansur-it-db" {
			pg = &sources[i]
		}
	}
	if pg == nil {
		t.Fatalf("postgres container not discovered: %+v", sources)
	}
	if pg.Database != "shop" || pg.User != "shop" {
		t.Errorf("discovered %+v", *pg)
	}
	files := t.TempDir()
	_ = os.WriteFile(filepath.Join(files, "upload.txt"), []byte("user upload"), 0o644)

	cfg := protocol.BackupConfig{Enabled: true, Confirmed: true, Repository: repo,
		S3AccessKeyID: "mansur", S3SecretAccessKey: "mansur-secret",
		Sources: []protocol.Source{*pg, {Kind: protocol.SourcePath, Path: files}}}

	res := backup.Run(ctx, cfg, "test")
	if !res.OK {
		t.Fatalf("backup failed: %s", res.Error)
	}
	rt := backup.RestoreTest(ctx, cfg, res.BytesTotal, protocol.RestoreTestFull)
	if !rt.OK {
		t.Fatalf("restore test failed: %s", rt.Error)
	}
	if rt.Databases != 1 || rt.TablesChecked < 1 || rt.RowsChecked < 1000 {
		t.Errorf("restore test counted too little: %+v", rt)
	}
	// quick test: only the dumps are restored, plus a sampled data check
	cfg.CheckDataPercent = 10
	qt := backup.RestoreTest(ctx, cfg, res.BytesTotal, protocol.RestoreTestQuick)
	if !qt.OK || qt.Kind != protocol.RestoreTestQuick || qt.Databases != 1 || qt.RowsChecked != rt.RowsChecked || qt.DataChecked != 10 {
		t.Fatalf("quick test: %+v", qt)
	}
	if qt.BytesRestored >= rt.BytesRestored {
		t.Errorf("quick test restored %d bytes, full %d: files were not skipped", qt.BytesRestored, rt.BytesRestored)
	}
	target, err := backup.Restore(ctx, cfg, protocol.RestoreArgs{SnapshotID: res.SnapshotID})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(target, files, "upload.txt"))
	if err != nil || !strings.Contains(string(b), "user upload") {
		t.Errorf("restored file: %q %v", b, err)
	}
}
