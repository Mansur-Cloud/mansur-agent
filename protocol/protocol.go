// Package protocol describes everything the Mansur agent sends to and receives
// from the control plane. It is the single source of truth for the wire format:
// the control plane keeps a byte-for-byte copy in internal/protocol (see ADR-009).
//
// If you want to know exactly what the agent sends about your server, read this
// file: there is nothing else.
package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Version is bumped on incompatible wire changes.
const Version = 1

// ---------------------------------------------------------------------------
// Enrollment

// EnrollRequest exchanges a one-time install token for a permanent agent key.
type EnrollRequest struct {
	Token  string `json:"token"`
	AnonID string `json:"anon_id,omitempty"` // links a previous `mansur check` run to the account
	// Mode is "observe" when installed with --observe ("только проверка"), else "full".
	Mode        string      `json:"mode,omitempty"`
	Fingerprint Fingerprint `json:"fingerprint"`
}

// Fingerprint is the server description sent at enrollment and with heartbeats.
// No environment variables, no file contents.
type Fingerprint struct {
	Hostname     string      `json:"hostname"`
	OS           string      `json:"os"`     // e.g. "Ubuntu 24.04.1 LTS"
	Kernel       string      `json:"kernel"` // uname -r
	Arch         string      `json:"arch"`   // amd64 / arm64
	CPUs         int         `json:"cpus"`
	MemoryMB     int64       `json:"memory_mb"`
	DiskTotalGB  int64       `json:"disk_total_gb"`
	Containers   []Container `json:"containers"`
	AgentVersion string      `json:"agent_version"`
	Timezone     string      `json:"timezone"`
	// MachineID is sha256 of /etc/machine-id (never the raw id): a reinstall on the same
	// machine replaces its old server record instead of taking another slot.
	MachineID string `json:"machine_id,omitempty"`
}

// Container is a running Docker container: name and image only.
type Container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

// EnrollResponse is returned once; the agent stores AgentKey in /etc/mansur.
type EnrollResponse struct {
	ServerID int64  `json:"server_id"`
	AgentKey string `json:"agent_key"`
	// CommandPublicKey is the base64 ed25519 key that signs every command.
	// The agent pins it at enrollment and refuses commands signed by anything else.
	CommandPublicKey string      `json:"command_public_key"`
	Config           AgentConfig `json:"config"`
}

// ---------------------------------------------------------------------------
// Configuration

// Agent modes.
const (
	ModeFull    = "full"    // checks, backups, auto-restart, commands
	ModeObserve = "observe" // "только проверка": checks and reports only, never changes anything
)

// GET /v1/agent/config is signed with the same ed25519 key as commands: the config decides
// what is backed up, where, and whether the agent may change anything, so the agent acts on
// it only after the signature checks out, exactly like a command. The signature covers the
// exact response body, the server id and the time it was signed, in two headers.
const (
	HeaderSignature = "X-Mansur-Signature" // base64 ed25519 over ConfigSigningPayload
	HeaderSignedAt  = "X-Mansur-Signed-At" // unix seconds
	// ConfigMaxAge: an older signed response is refused, so a captured config cannot be
	// replayed later (the agent asks for a fresh one every 5 minutes).
	ConfigMaxAge = time.Hour
)

// ConfigSigningPayload is the byte string signed for a config response.
func ConfigSigningPayload(serverID int64, signedAt int64, body []byte) []byte {
	return []byte(fmt.Sprintf("mansur-cfg-v1\n%d\n%d\n%s", serverID, signedAt, body))
}

// VerifyConfig checks a config response: signature by the pinned key, this server, not
// older than ConfigMaxAge (and not from the future beyond the same margin).
func VerifyConfig(pub ed25519.PublicKey, serverID int64, signature, signedAt string, body []byte, now time.Time) error {
	if signature == "" {
		return errors.New("config is not signed")
	}
	ts, err := strconv.ParseInt(signedAt, 10, 64)
	if err != nil {
		return errors.New("config: bad " + HeaderSignedAt)
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(pub, ConfigSigningPayload(serverID, ts, body), sig) {
		return errors.New("config: invalid signature")
	}
	if age := now.Sub(time.Unix(ts, 0)); age > ConfigMaxAge || age < -ConfigMaxAge {
		return fmt.Errorf("config: signed %s ago, outside the allowed hour", age.Round(time.Second))
	}
	return nil
}

// AgentConfig is pulled via GET /v1/agent/config (ETag = Version), signed (VerifyConfig).
type AgentConfig struct {
	Version string `json:"version"`
	Mode    string `json:"mode"`
	// Plan is the account's tariff id (free, paid, ...), for logs and reports only: what
	// the tariff allows comes in the fields below (BackupConfig.BeforeUpdate and others),
	// so a new tariff needs no agent release.
	Plan       string        `json:"plan"`
	Backup     BackupConfig  `json:"backup"`
	HTTPChecks []HTTPCheck   `json:"http_checks"`
	Restart    RestartPolicy `json:"restart"`
	// IgnoredContainers are never auto-restarted nor alerted on.
	IgnoredContainers []string `json:"ignored_containers"`
}

// BackupConfig tells the agent what, when and where to back up.
type BackupConfig struct {
	Enabled bool `json:"enabled"`
	// Confirmed is false until the user approves the discovered plan in the bot.
	Confirmed bool `json:"confirmed"`
	// Hour/Minute are local server time; the control plane adds a random jitter per server.
	Hour   int `json:"hour"`
	Minute int `json:"minute"`
	// Repository is a restic repository URL, e.g. s3:https://s3.ru-1.storage.selcloud.ru/mansur/a12/s34
	Repository string `json:"repository"`
	// S3 credentials for the repository. The agent runs `forget --prune` itself (ADR-011 in
	// mansur-server), so the key may delete; protection against deletion is on the bucket side.
	S3AccessKeyID     string `json:"s3_access_key_id"`
	S3SecretAccessKey string `json:"s3_secret_access_key"`
	// S3Region is the signing region of the provider (Timeweb: ru-1); empty = auto-detect.
	S3Region  string    `json:"s3_region,omitempty"`
	Sources   []Source  `json:"sources"`
	Excludes  []string  `json:"excludes"`
	Retention Retention `json:"retention"`
	// RestoreTestEveryDays: full restore test (the whole latest snapshot downloaded from storage).
	RestoreTestEveryDays int `json:"restore_test_every_days"`
	// QuickTestEveryDays: quick test between full ones, with no download from storage:
	// the fresh dumps are loaded into throwaway containers on the server right after
	// dumping, before upload, then restic check reads CheckDataPercent of the repository
	// data (0 = structure only). Downloading the whole snapshot every week costs more in
	// egress than the storage itself (ADR-018, docs/s3-providers.md).
	QuickTestEveryDays int `json:"quick_test_every_days,omitempty"`
	CheckDataPercent   int `json:"check_data_percent,omitempty"`
	// BeforeUpdate: take a backup before the agent updates itself (paid tariffs).
	BeforeUpdate bool `json:"before_update,omitempty"`
}

// Source kinds.
const (
	SourcePostgres = "postgres"
	SourceMySQL    = "mysql"
	SourceMongo    = "mongo"
	SourceRedis    = "redis"
	SourceSQLite   = "sqlite"
	SourcePath     = "path"   // a directory or a file
	SourceVolume   = "volume" // a docker volume
)

// Source is one thing to back up.
type Source struct {
	Kind      string `json:"kind"`
	Container string `json:"container,omitempty"` // for databases running in docker
	// Port of a database installed on the host itself (apt/yum + systemd, no Docker).
	// Container is empty for those; the agent dumps them as the database's system user.
	Port int `json:"port,omitempty"`
	// Path: for path / sqlite / volume mountpoint; for a database on the host that listens
	// on a unix socket only (no Port), that socket.
	Path string `json:"path,omitempty"`
	// File: Path is a single file (a bind-mounted config), not a directory. For wording only.
	File     bool   `json:"file,omitempty"`
	Database string `json:"database,omitempty"`
	User     string `json:"user,omitempty"`
	// Version of the database server, used to start a matching container in the restore test.
	Version string `json:"version,omitempty"`
	Image   string `json:"image,omitempty"`
}

// Key is a stable identifier of the source, used in events and plans.
func (s Source) Key() string {
	switch s.Kind {
	case SourcePath, SourceVolume, SourceSQLite:
		return s.Kind + ":" + s.Path
	default:
		if s.Container == "" && s.Port != 0 {
			return fmt.Sprintf("%s:host:%d/%s", s.Kind, s.Port, s.Database)
		}
		if s.Container == "" && s.Path != "" {
			return fmt.Sprintf("%s:host:%s/%s", s.Kind, s.Path, s.Database)
		}
		return s.Kind + ":" + s.Container + "/" + s.Database
	}
}

// Retention follows restic forget flags.
type Retention struct {
	Hourly  int `json:"hourly"`
	Daily   int `json:"daily"`
	Weekly  int `json:"weekly"`
	Monthly int `json:"monthly"`
}

// HTTPCheck is an URL checked by the agent locally (and by the control plane from outside).
type HTTPCheck struct {
	URL      string `json:"url"`
	TimeoutS int    `json:"timeout_s"`
}

// RestartPolicy limits auto-restarts: no more than MaxRestarts within WindowMin.
type RestartPolicy struct {
	Enabled     bool `json:"enabled"`
	MaxRestarts int  `json:"max_restarts"`
	WindowMin   int  `json:"window_min"`
}

// ---------------------------------------------------------------------------
// Heartbeat

type Heartbeat struct {
	AgentVersion  string      `json:"agent_version"`
	UptimeS       int64       `json:"uptime_s"`
	ConfigVersion string      `json:"config_version"`
	QueueLen      int         `json:"queue_len"`
	Fingerprint   Fingerprint `json:"fingerprint"`
}

// ---------------------------------------------------------------------------
// Events

// Event kinds sent by the agent.
const (
	EventAgentStarted     = "agent.started"
	EventCheckState       = "check.state"       // a check changed state
	EventServiceRestarted = "service.restarted" // auto-restart happened (or gave up)
	EventBackupFinished   = "backup.finished"   // a backup run finished (ok or not)
	EventRestoreTest      = "restore_test.finished"
	EventPlanProposed     = "backup.plan_proposed" // discovered sources, waiting for user approval
	EventCommandAudit     = "command.audit"
)

// Check states.
const (
	StateOK   = "ok"
	StateWarn = "warn"
	StateCrit = "crit"
)

// Event is one thing that happened on the server. ID is generated by the agent
// (random) so retries after a network failure are idempotent.
type Event struct {
	ID      string    `json:"id"`
	TS      time.Time `json:"ts"`
	Kind    string    `json:"kind"`
	Check   string    `json:"check,omitempty"`   // e.g. "container:shop-bot", "disk:/", "ssl:shop.ru"
	State   string    `json:"state,omitempty"`   // ok / warn / crit
	Message string    `json:"message,omitempty"` // human readable, Russian
	// AutoFixed is true when the agent already fixed the problem (e.g. restarted a container).
	AutoFixed bool `json:"auto_fixed,omitempty"`
	// Logs: last 100 lines of a crashed container. Sent to the user in Telegram, kept 7 days.
	Logs string          `json:"logs,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// EventsRequest is a batch, at most MaxEventsPerBatch events.
type EventsRequest struct {
	Events []Event `json:"events"`
}

const MaxEventsPerBatch = 500

// BackupResult is Event.Data for EventBackupFinished.
type BackupResult struct {
	OK         bool      `json:"ok"`
	SnapshotID string    `json:"snapshot_id,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	BytesAdded int64     `json:"bytes_added"`
	BytesTotal int64     `json:"bytes_total"`
	// RepoBytes: the server's whole repository in storage after deduplication and
	// compression (restic stats raw-data). This is what we pay the S3 provider for.
	RepoBytes int64    `json:"repo_bytes,omitempty"`
	Sources   []string `json:"sources"`
	// Missing: paths of the plan that do not exist on the server any more (or were
	// mistyped by the user). The backup still runs; the user is told.
	Missing []string `json:"missing,omitempty"`
	Error   string   `json:"error,omitempty"`
	Trigger string   `json:"trigger"` // schedule / command / pre_update
}

// RestoreTestResult is Event.Data for EventRestoreTest.
// Restore test kinds.
const (
	RestoreTestFull  = "full"
	RestoreTestQuick = "quick"
)

type RestoreTestResult struct {
	OK            bool   `json:"ok"`
	Kind          string `json:"kind,omitempty"` // full (default for old agents) / quick
	DataChecked   int    `json:"data_checked_percent,omitempty"`
	SnapshotID    string `json:"snapshot_id"`
	Databases     int    `json:"databases"`
	TablesChecked int    `json:"tables_checked"`
	RowsChecked   int64  `json:"rows_checked"`
	FilesRestored int64  `json:"files_restored"`
	BytesRestored int64  `json:"bytes_restored"`
	DurationS     int    `json:"duration_s"`
	Error         string `json:"error,omitempty"`
}

// PlanProposal is Event.Data for EventPlanProposed.
type PlanProposal struct {
	Sources []Source `json:"sources"`
	// Notes are what the agent found but cannot back up by itself, in plain Russian:
	// a database without access, a hosting panel, a missing dump tool. The bot shows
	// them under "не смог забрать", so a gap is visible on day one.
	Notes []string `json:"notes,omitempty"`
}

// ---------------------------------------------------------------------------
// Commands

// The closed list of commands. There is no shell command and there never will be (ADR-002).
const (
	CmdBackupRun      = "backup.run"
	CmdBackupRestore  = "backup.restore"
	CmdBackupVerify   = "backup.verify"
	CmdBackupSnaps    = "backup.snapshots"
	CmdServiceRestart = "service.restart"
	CmdConfigApply    = "config.apply"
	CmdBaselineApply  = "baseline.apply"
	CmdAgentUpdate    = "agent.update"
	CmdAgentUninstall = "agent.uninstall"
)

// AllowedCommands is what the agent will ever execute.
var AllowedCommands = map[string]bool{
	CmdBackupRun: true, CmdBackupRestore: true, CmdBackupVerify: true, CmdBackupSnaps: true,
	CmdServiceRestart: true, CmdConfigApply: true, CmdBaselineApply: true,
	CmdAgentUpdate: true, CmdAgentUninstall: true,
}

// Command is delivered through the long-poll. Signature is ed25519 over SigningPayload.
type Command struct {
	ID        int64           `json:"id"`
	ServerID  int64           `json:"server_id"`
	Kind      string          `json:"kind"`
	Args      json.RawMessage `json:"args"`
	IssuedAt  time.Time       `json:"issued_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	Signature string          `json:"signature"` // base64
}

// SigningPayload is the canonical byte string that is signed. Binding the
// server id and expiry prevents replaying a command on another server or later.
func SigningPayload(c Command) []byte {
	args := c.Args
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	return []byte(fmt.Sprintf("mansur-cmd-v1\n%d\n%d\n%s\n%d\n%d\n%s",
		c.ID, c.ServerID, c.Kind, c.IssuedAt.Unix(), c.ExpiresAt.Unix(), args))
}

// CommandsResponse is the long-poll answer; empty when nothing arrived within wait.
type CommandsResponse struct {
	Commands []Command `json:"commands"`
}

// CommandResult is posted to /v1/agent/commands/{id}/result.
type CommandResult struct {
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Output string          `json:"output,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
	// Reported: the outcome already went out as an event (backup.finished,
	// restore_test.finished), so the control plane sends no separate message about the
	// command (a failed backup used to arrive twice, 2026-12-19).
	Reported bool `json:"reported,omitempty"`
}

// Command arguments.

type RestoreArgs struct {
	SnapshotID string `json:"snapshot_id"`
	// Include limits restore to a path inside the snapshot; empty = everything.
	Include string `json:"include,omitempty"`
	// Target directory. Default is /var/lib/mansur/restore/<snapshot>, i.e. next to,
	// never on top of current data. In-place restore is not available in the MVP.
	Target string `json:"target,omitempty"`
}

type ServiceRestartArgs struct {
	Container string `json:"container,omitempty"`
	Unit      string `json:"unit,omitempty"`
}

type BaselineArgs struct {
	Item string `json:"item"` // ufw / fail2ban / unattended-upgrades
}

type UpdateArgs struct {
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"` // base64 ed25519 of the binary by the release key
}

type Snapshot struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Paths []string  `json:"paths"`
	Size  int64     `json:"size,omitempty"`
}

// ---------------------------------------------------------------------------
// mansur check telemetry (opt-in only, ADR-007)

// Finding severities.
const (
	SevCrit = "crit"
	SevWarn = "warn"
	SevInfo = "info"
)

type Finding struct {
	ID          string `json:"id"` // stable id, e.g. "ssh.root_password"
	Group       string `json:"group"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail,omitempty"`
	FixURL      string `json:"fix_url,omitempty"`
	AutoFixable bool   `json:"auto_fixable"`
	// Facts are short technical facts safe to publish: settings, counts, sizes. Never
	// hostnames, domains, paths inside sites or container names. Shared reports keep them.
	Facts []string `json:"facts,omitempty"`
}

// Check statuses in a shared report.
const (
	CheckOK   = "ok"   // ran, nothing found
	CheckFail = "fail" // ran, findings below
	CheckSkip = "skip" // does not apply to this server (no Docker, no sshd...)
)

// CheckResult is one check that ran, passed ones included, so a shared report shows
// what was looked at and not only what is wrong.
type CheckResult struct {
	ID     string `json:"id"` // "ssh", "firewall"
	Group  string `json:"group"`
	Title  string `json:"title"`          // what is checked: "Вход по SSH"
	Status string `json:"status"`         // CheckOK / CheckFail / CheckSkip
	Note   string `json:"note,omitempty"` // public fact for ok and skip: "пароли выключены", "Docker не установлен"
}

// CheckSystem is an anonymous summary of the machine for a shared report: sizes and
// versions only, nothing that names the server or its owner.
type CheckSystem struct {
	Kernel       string  `json:"kernel,omitempty"`
	CPUs         int     `json:"cpus,omitempty"`
	MemoryMB     int64   `json:"memory_mb,omitempty"`
	SwapMB       int64   `json:"swap_mb"`
	DiskTotalGB  float64 `json:"disk_total_gb,omitempty"` // root filesystem
	DiskUsedPct  float64 `json:"disk_used_pct,omitempty"`
	Load1        float64 `json:"load1"`
	UptimeHours  int64   `json:"uptime_hours,omitempty"`
	Docker       string  `json:"docker,omitempty"` // server version, empty without Docker
	Containers   int     `json:"containers"`
	ContainersUp int     `json:"containers_up"`
	Root         bool    `json:"root"` // run as root: without it SSH settings and the kernel log are not visible
}

// CheckTelemetry is sent only after an explicit "y". No hostname, no IP, no paths.
type CheckTelemetry struct {
	AnonID       string   `json:"anon_id"`
	Score        int      `json:"score"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	FindingIDs   []string `json:"finding_ids"`
	AgentVersion string   `json:"agent_version"`
	UTMSource    string   `json:"utm_source,omitempty"`
	UTMMedium    string   `json:"utm_medium,omitempty"`
	UTMCampaign  string   `json:"utm_campaign,omitempty"`
	DurationMS   int64    `json:"duration_ms"`
	Owner        string   `json:"owner,omitempty"` // OwnerSelf or OwnerClient, empty: not answered
}

// Whose server was checked: the optional second question of `mansur check`.
const (
	OwnerSelf   = "own"
	OwnerClient = "client"
)

// CheckReport is uploaded with --share and gets a public link. Details are
// stripped of hostnames and paths by the CLI before upload; Facts, Checks and System
// carry the technical part that is safe to publish (agent 0.1.7+).
type CheckReport struct {
	CheckTelemetry
	Findings []Finding     `json:"findings"`
	Checks   []CheckResult `json:"checks,omitempty"`
	System   *CheckSystem  `json:"system,omitempty"`
}

type CheckReportResponse struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}
