// Package expiring keeps values for a limited time.
package expiring

import (
	"container/list"
	"sync"
	"time"
)

// Map drops its oldest entry when it is full. The zero value is ready for use.
// Every value should get the same lifetime.
type Map[T any] struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   list.List // Oldest first.
}

type entry[T any] struct {
	key   string
	value T
	until time.Time
}

// Put adds or replaces a value.
func (m *Map[T]) Put(key string, value T, lifetime time.Duration, capacity int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = map[string]*list.Element{}
	}
	m.remove(key)
	now := time.Now()
	for oldest := m.order.Front(); oldest != nil; oldest = m.order.Front() {
		found := oldest.Value.(entry[T])
		if found.until.After(now) && m.order.Len() < capacity {
			break
		}
		m.remove(found.key)
	}
	m.entries[key] = m.order.PushBack(entry[T]{key, value, now.Add(lifetime)})
}

// Get reports false for a missing or expired value.
func (m *Map[T]) Get(key string) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.get(key)
}

// Take returns and removes a value in one step.
func (m *Map[T]) Take(key string) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer m.remove(key)
	return m.get(key)
}

func (m *Map[T]) get(key string) (value T, ok bool) {
	if element := m.entries[key]; element != nil {
		if found := element.Value.(entry[T]); found.until.After(time.Now()) {
			return found.value, true
		}
	}
	return value, false
}

func (m *Map[T]) remove(key string) {
	if element := m.entries[key]; element != nil {
		m.order.Remove(element)
		delete(m.entries, key)
	}
}
