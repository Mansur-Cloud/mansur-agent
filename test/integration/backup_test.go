//go:build integration

package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/backup"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// Needs the environment from run.sh: container mansur-it-db and a restic repository in MANSUR_IT_REPO.
// Without MANSUR_IT_REPO it expects S3 (e.g. MinIO) on 127.0.0.1:9000.
func TestBackupRestoreTestRestore(t *testing.T) {
	ctx := context.Background()
	state.EtcDir, state.VarDir = t.TempDir(), t.TempDir()
	repo := os.Getenv("MANSUR_IT_REPO")
	if repo == "" {
		repo = "s3:http://127.0.0.1:9000/mansur-it/a1/s1"
	}
	sources, _ := backup.Discover(ctx)
	var pgs []protocol.Source
	for _, s := range sources {
		if s.Kind == protocol.SourcePostgres && s.Container == "mansur-it-db" {
			pgs = append(pgs, s)
		}
	}
	// run.sh creates "shop" (POSTGRES_DB default) and a second database "analytics"
	if len(pgs) != 2 || pgs[0].Database != "shop" || pgs[1].Database != "analytics" || pgs[0].User != "shop" {
		t.Fatalf("postgres databases discovered: %+v (all sources %+v)", pgs, sources)
	}
	files := t.TempDir()
	_ = os.WriteFile(filepath.Join(files, "upload.txt"), []byte("user upload"), 0o644)

	cfg := protocol.BackupConfig{Enabled: true, Confirmed: true, Repository: repo,
		S3AccessKeyID: "mansur", S3SecretAccessKey: "mansur-secret",
		Sources: []protocol.Source{pgs[0], pgs[1], {Kind: protocol.SourcePath, Path: files}}}

	res := backup.Run(ctx, cfg, "test")
	if !res.OK {
		t.Fatalf("backup failed: %s", res.Error)
	}
	if res.RepoBytes <= 0 {
		t.Errorf("repository size not reported: %+v", res)
	}
	volumesBefore := danglingVolumes(t)
	rt := backup.RestoreTest(ctx, cfg, res.BytesTotal)
	if !rt.OK || rt.Kind != protocol.RestoreTestFull {
		t.Fatalf("restore test failed: %+v", rt)
	}
	// the throwaway database server must not leave its data volume on the owner's disk
	if after := danglingVolumes(t); after > volumesBefore {
		t.Errorf("restore test left %d anonymous volumes", after-volumesBefore)
	}
	if rt.Databases != 2 || rt.TablesChecked < 2 || rt.RowsChecked < 1000 {
		t.Errorf("restore test counted too little: %+v", rt)
	}
	// quick test: dumps are verified locally before upload, then a sampled data check
	cfg.CheckDataPercent = 10
	res2, qt := backup.RunVerified(ctx, cfg, "test")
	if !res2.OK {
		t.Fatalf("verified backup failed: %s", res2.Error)
	}
	if !qt.OK || qt.Kind != protocol.RestoreTestQuick || qt.Databases != 2 || qt.RowsChecked != rt.RowsChecked ||
		qt.DataChecked != 10 || qt.SnapshotID != res2.SnapshotID || qt.BytesRestored != 0 {
		t.Fatalf("quick test: %+v", qt)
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

func danglingVolumes(t *testing.T) int {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), "docker", "volume", "ls", "-q", "-f", "dangling=true").Output()
	if err != nil {
		t.Fatalf("docker volume ls: %v", err)
	}
	return len(strings.Fields(string(out)))
}
