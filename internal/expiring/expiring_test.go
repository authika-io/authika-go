package expiring

import (
	"testing"
	"time"
)

func TestDeletedEntriesDoNotEvictLiveOnes(t *testing.T) {
	var m Map[string]
	m.Put("kept", "value", time.Minute, 2)
	for i := 0; i < 10; i++ {
		m.Put("short", "value", time.Minute, 2)
		if _, ok := m.Take("short"); !ok {
			t.Fatal("missing")
		}
	}
	if value, ok := m.Get("kept"); !ok || value != "value" || m.order.Len() != 1 {
		t.Fatal("evicted")
	}
	m.Put("second", "", time.Minute, 2)
	m.Put("third", "", time.Minute, 2)
	if _, ok := m.Get("kept"); ok {
		t.Fatal("no limit")
	}
	if _, ok := m.Get("second"); !ok {
		t.Fatal("evicted too much")
	}
	m.Put("old", "", 0, 2)
	if _, ok := m.Take("old"); ok {
		t.Fatal("expired entry")
	}
}
