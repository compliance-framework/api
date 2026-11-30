package handler

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/badge"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestBadgeStateCache(t *testing.T) {
	now := time.Unix(0, 0)
	newCache := func(max int) *badgeStateCache {
		c := newBadgeStateCache(30*time.Second, max)
		c.now = func() time.Time { return now }
		return c
	}
	var calls int
	compute := func(state badge.State) func() (badge.State, error) {
		return func() (badge.State, error) {
			calls++
			return state, nil
		}
	}
	get := func(c *badgeStateCache, id uuid.UUID, predicate string, state badge.State) badge.State {
		got, err := c.get(id, predicate, compute(state))
		require.NoError(t, err)
		return got
	}

	t.Run("serves the cached state until the TTL passes", func(t *testing.T) {
		c, id := newCache(10), uuid.New()
		calls = 0
		require.Equal(t, badge.StatePassing, get(c, id, "p", badge.StatePassing))
		now = now.Add(29 * time.Second)
		require.Equal(t, badge.StatePassing, get(c, id, "p", badge.StateFailing))
		require.Equal(t, 1, calls)
		now = now.Add(time.Second)
		require.Equal(t, badge.StateFailing, get(c, id, "p", badge.StateFailing))
		require.Equal(t, 2, calls)
	})

	t.Run("a changed predicate or invalidation misses", func(t *testing.T) {
		c, id := newCache(10), uuid.New()
		calls = 0
		get(c, id, "p", badge.StatePassing)
		require.Equal(t, badge.StateFailing, get(c, id, "q", badge.StateFailing))
		c.invalidate(id)
		require.Equal(t, badge.StateUnknown, get(c, id, "q", badge.StateUnknown))
		require.Equal(t, 3, calls)
	})

	t.Run("errors are not cached", func(t *testing.T) {
		c, id := newCache(10), uuid.New()
		_, err := c.get(id, "p", func() (badge.State, error) { return "", errors.New("boom") })
		require.Error(t, err)
		require.Equal(t, badge.StatePassing, get(c, id, "p", badge.StatePassing))
	})

	t.Run("size is bounded, evicting the oldest", func(t *testing.T) {
		c := newCache(2)
		a, b, d := uuid.New(), uuid.New(), uuid.New()
		get(c, a, "p", badge.StatePassing)
		now = now.Add(time.Second)
		get(c, b, "p", badge.StatePassing)
		now = now.Add(time.Second)
		get(c, d, "p", badge.StatePassing)
		require.Len(t, c.entries, 2)
		require.NotContains(t, c.entries, a)
	})

	t.Run("concurrent misses run one query", func(t *testing.T) {
		c, id := newBadgeStateCache(time.Minute, 10), uuid.New()
		var queries atomic.Int32
		release := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				state, err := c.get(id, "p", func() (badge.State, error) {
					queries.Add(1)
					<-release
					return badge.StatePassing, nil
				})
				require.NoError(t, err)
				require.Equal(t, badge.StatePassing, state)
			}()
		}
		time.Sleep(50 * time.Millisecond)
		close(release)
		wg.Wait()
		require.Equal(t, int32(1), queries.Load())
	})
}
