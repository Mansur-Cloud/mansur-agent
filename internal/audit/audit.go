// Package audit appends every received command to /var/log/mansur/audit.log, a file
// the client can read on their own server (tech doc 4.3, 9.2).
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	mu   sync.Mutex
	Path = "/var/log/mansur/audit.log"
)

type Entry struct {
	TS        time.Time       `json:"ts"`
	CommandID int64           `json:"command_id"`
	Kind      string          `json:"kind"`
	Args      json.RawMessage `json:"args,omitempty"`
	Signature string          `json:"signature"`
	Verified  bool            `json:"signature_valid"`
	Outcome   string          `json:"outcome"` // rejected / started / ok / failed
	Error     string          `json:"error,omitempty"`
}

func Write(e Entry) {
	mu.Lock()
	defer mu.Unlock()
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	_ = os.MkdirAll(filepath.Dir(Path), 0o750)
	f, err := os.OpenFile(Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	_, _ = f.Write(append(b, '\n'))
}
