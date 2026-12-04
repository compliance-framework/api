package handler

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/compliance-framework/api/internal/badge"
	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"
)

const (
	// badgeStateTTL bounds how stale a public badge's state may be. The aggregate walks
	// every evidence stream, so the anonymous route must not run it on every hit.
	badgeStateTTL = 30 * time.Second
	// badgeStateMaxEntries bounds the cache to this many published filters.
	badgeStateMaxEntries = 1024
)

// badgeStateCache caches the aggregate badge state per filter ID. Only the state is
// cached: callers still look the filter up by slug on every request, so disabling or
// renaming a badge revokes it at once, and the label is rendered from the live row.
// Entries remember the effective predicate they were computed for, so a filter
// rewritten by any path (an update, a scope edit) misses; concurrent misses for the
// same filter and predicate share one query.
type badgeStateCache struct {
	ttl        time.Duration
	maxEntries int
	now        func() time.Time

	mu      sync.Mutex
	entries map[uuid.UUID]badgeStateEntry
	flight  singleflight.Group
}

type badgeStateEntry struct {
	predicate  string
	state      badge.State
	computedAt time.Time
}

func newBadgeStateCache(ttl time.Duration, maxEntries int) *badgeStateCache {
	if maxEntries < 1 {
		maxEntries = 1
	}
	return &badgeStateCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		now:        time.Now,
		entries:    map[uuid.UUID]badgeStateEntry{},
	}
}

// get returns the cached state of filter id for predicate, or computes and caches it.
// Errors are not cached.
func (c *badgeStateCache) get(id uuid.UUID, predicate any, compute func() (badge.State, error)) (badge.State, error) {
	raw, err := json.Marshal(predicate)
	if err != nil {
		return "", err
	}
	key := string(raw)

	c.mu.Lock()
	entry, ok := c.entries[id]
	fresh := ok && entry.predicate == key && c.now().Sub(entry.computedAt) < c.ttl
	c.mu.Unlock()
	if fresh {
		return entry.state, nil
	}

	v, err, _ := c.flight.Do(id.String()+"|"+key, func() (any, error) {
		computedAt := c.now()
		state, err := compute()
		if err != nil {
			return nil, err
		}
		c.store(id, badgeStateEntry{predicate: key, state: state, computedAt: computedAt})
		return state, nil
	})
	if err != nil {
		return "", err
	}
	return v.(badge.State), nil
}

// store saves the entry, first dropping expired entries and then, while still full,
// the oldest one.
func (c *badgeStateCache) store(id uuid.UUID, entry badgeStateEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, e := range c.entries {
		if now.Sub(e.computedAt) >= c.ttl {
			delete(c.entries, k)
		}
	}
	delete(c.entries, id)
	for len(c.entries) >= c.maxEntries {
		var oldest uuid.UUID
		first := true
		for k, e := range c.entries {
			if first || e.computedAt.Before(c.entries[oldest].computedAt) {
				oldest, first = k, false
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[id] = entry
}

// invalidate drops the cached state of filter id.
func (c *badgeStateCache) invalidate(id uuid.UUID) {
	c.mu.Lock()
	delete(c.entries, id)
	c.mu.Unlock()
}
