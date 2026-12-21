// Package state stores the agent's local files:
//
//	/etc/mansur/agent.yaml     identity (server id, agent key, pinned command key) + local overrides
//	/etc/mansur/restic.key     backup encryption key: generated here, never leaves the server
//	/etc/mansur/db/<container> a database login the owner gave (mansur db-login), never leaves the server
//	/var/lib/mansur/config.json last config received from the control plane (works offline)
package state

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

var (
	EtcDir = "/etc/mansur"
	VarDir = "/var/lib/mansur"
	LogDir = "/var/log/mansur"
)

type Overrides struct {
	// Local edits win over the control plane and are shown as "изменено вручную".
	IgnoredContainers []string `yaml:"ignored_containers,omitempty"`
	ExtraPaths        []string `yaml:"extra_paths,omitempty"`
	DisableRestart    bool     `yaml:"disable_restart,omitempty"`
	ObserveOnly       bool     `yaml:"observe_only,omitempty"`
}

type Identity struct {
	API              string    `yaml:"api"`
	ServerID         int64     `yaml:"server_id"`
	AgentKey         string    `yaml:"agent_key"`
	CommandPublicKey string    `yaml:"command_public_key"`
	Overrides        Overrides `yaml:"overrides"`
}

func identityPath() string { return filepath.Join(EtcDir, "agent.yaml") }

func LoadIdentity() (*Identity, error) {
	b, err := os.ReadFile(identityPath())
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := yaml.Unmarshal(b, &id); err != nil {
		return nil, err
	}
	if id.AgentKey == "" || id.API == "" {
		return nil, errors.New("agent.yaml is incomplete: run mansur connect --token <token>")
	}
	return &id, nil
}

func SaveIdentity(id *Identity) error {
	if err := os.MkdirAll(EtcDir, 0o700); err != nil {
		return err
	}
	b, err := yaml.Marshal(id)
	if err != nil {
		return err
	}
	header := "# Mansur agent identity. Keep private (contains the agent key).\n# The overrides section is yours: local edits take priority over the control plane.\n"
	return writeAtomic(identityPath(), append([]byte(header), b...), 0o600)
}

func SaveConfig(cfg *protocol.AgentConfig) error {
	if err := os.MkdirAll(VarDir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return writeAtomic(filepath.Join(VarDir, "config.json"), b, 0o600)
}

func LoadConfig() (*protocol.AgentConfig, error) {
	b, err := os.ReadFile(filepath.Join(VarDir, "config.json"))
	if err != nil {
		return nil, err
	}
	var cfg protocol.AgentConfig
	return &cfg, json.Unmarshal(b, &cfg)
}

// Apply merges local overrides into the server config.
func (o Overrides) Apply(cfg protocol.AgentConfig) protocol.AgentConfig {
	cfg.IgnoredContainers = append(append([]string{}, cfg.IgnoredContainers...), o.IgnoredContainers...)
	for _, p := range o.ExtraPaths {
		cfg.Backup.Sources = append(cfg.Backup.Sources, protocol.Source{Kind: protocol.SourcePath, Path: p})
	}
	if o.DisableRestart {
		cfg.Restart.Enabled = false
	}
	if o.ObserveOnly {
		cfg.Mode = protocol.ModeObserve
	}
	if cfg.Mode == protocol.ModeObserve {
		cfg.Restart.Enabled = false
		cfg.Backup.Enabled = false
	}
	return cfg
}

// ResticPassword returns the backup encryption key, generating it on first use.
// It never leaves this server (tech doc 5.3); `mansur backup key` prints it.
func ResticPassword() (string, error) {
	p := filepath.Join(EtcDir, "restic.key")
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		return strings.TrimSpace(string(b)), nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(buf)
	if err := os.MkdirAll(EtcDir, 0o700); err != nil {
		return "", err
	}
	return key, writeAtomic(p, []byte(key+"\n"), 0o600)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// dbLoginPath: a docker container name is [a-zA-Z0-9][a-zA-Z0-9_.-]*, safe as a file name.
func dbLoginPath(container string) (string, error) {
	if container == "" || strings.ContainsAny(container, "/\\") || strings.HasPrefix(container, ".") {
		return "", errors.New("неверное имя контейнера")
	}
	return filepath.Join(EtcDir, "db", container), nil
}

// DBLogin is the login the owner gave for a database container with `mansur db-login`,
// for databases whose password is not in the container's environment. Like the backup
// key, it stays on this server: the agent passes it into the container and nowhere else.
func DBLogin(container string) (user, pass string, ok bool) {
	p, err := dbLoginPath(container)
	if err != nil {
		return "", "", false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", "", false
	}
	user, pass, _ = strings.Cut(strings.TrimRight(string(b), "\n"), "\n")
	return user, pass, true
}

// SaveDBLogin stores it (0600 in a 0700 dir); an empty user and password removes it.
func SaveDBLogin(container, user, pass string) error {
	p, err := dbLoginPath(container)
	if err != nil {
		return err
	}
	if user == "" && pass == "" {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if strings.ContainsAny(user, "\n") || strings.ContainsAny(pass, "\n") {
		return errors.New("логин и пароль не могут содержать перевод строки")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return writeAtomic(p, []byte(user+"\n"+pass+"\n"), 0o600)
}
