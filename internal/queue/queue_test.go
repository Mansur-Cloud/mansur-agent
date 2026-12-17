package queue

import (
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func TestQueueSurvivesRestartAndTrims(t *testing.T) {
	dir := t.TempDir()
	q := Open(dir)
	q.Push(protocol.Event{Kind: "a", TS: time.Now().Add(-8 * 24 * time.Hour)}) // older than 7 days
	q.Push(protocol.Event{Kind: "b"})
	q.Push(protocol.Event{Kind: "c"})
	q2 := Open(dir) // agent restarted
	if q2.Len() != 2 {
		t.Fatalf("len after reopen: %d", q2.Len())
	}
	batch := q2.Peek(10)
	if batch[0].Kind != "b" || batch[0].ID == "" {
		t.Errorf("order/id: %+v", batch[0])
	}
	q2.Ack(1)
	if Open(dir).Len() != 1 {
		t.Error("ack not persisted")
	}
}
