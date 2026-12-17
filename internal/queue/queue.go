// Package queue keeps agent events on disk while the control plane is unreachable:
// up to 10 000 events or 7 days (tech doc 4.3). The server is idempotent by event id,
// so re-sending after a crash is safe.
package queue

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

const (
	MaxEvents = 10000
	MaxAge    = 7 * 24 * time.Hour
)

type Queue struct {
	mu     sync.Mutex
	path   string
	events []protocol.Event
}

func Open(dir string) *Queue {
	q := &Queue{path: filepath.Join(dir, "queue.jsonl")}
	if f, err := os.Open(q.path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var e protocol.Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				q.events = append(q.events, e)
			}
		}
		f.Close()
	}
	return q
}

func NewID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (q *Queue) Push(e protocol.Event) {
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.events = append(q.events, e)
	q.trimLocked()
	q.persistLocked()
}

// Peek returns up to n oldest events without removing them.
func (q *Queue) Peek(n int) []protocol.Event {
	q.mu.Lock()
	defer q.mu.Unlock()
	if n > len(q.events) {
		n = len(q.events)
	}
	return append([]protocol.Event(nil), q.events[:n]...)
}

// Ack removes the first n events after they were delivered.
func (q *Queue) Ack(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if n > len(q.events) {
		n = len(q.events)
	}
	q.events = q.events[n:]
	q.persistLocked()
}

func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.events)
}

func (q *Queue) trimLocked() {
	cut := 0
	for cut < len(q.events) && time.Since(q.events[cut].TS) > MaxAge {
		cut++
	}
	if over := len(q.events) - cut - MaxEvents; over > 0 {
		cut += over
	}
	q.events = q.events[cut:]
}

func (q *Queue) persistLocked() {
	_ = os.MkdirAll(filepath.Dir(q.path), 0o700)
	tmp := q.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	w := bufio.NewWriter(f)
	for _, e := range q.events {
		b, _ := json.Marshal(e)
		_, _ = w.Write(append(b, '\n'))
	}
	_ = w.Flush()
	_ = f.Close()
	_ = os.Rename(tmp, q.path)
}
