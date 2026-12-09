package effects

import (
	"fmt"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Keys spread over EffectKeyStripes stripes. Once a transaction holds its stripes, a later
// call is a no-op for keys in them and fails for keys needing another one: taking it then,
// out of the global order, could deadlock.
func TestEffectKeyStripes(t *testing.T) {
	seen := map[int]bool{}
	for i := range 10 * EffectKeyStripes {
		s := effectKeyStripe(fmt.Sprintf("rules-effect:key-%d", i))
		require.GreaterOrEqual(t, s, 0)
		require.Less(t, s, EffectKeyStripes)
		seen[s] = true
	}
	assert.Greater(t, len(seen), EffectKeyStripes*9/10, "keys use most stripes")
	assert.Len(t, map[int64]bool{stripeLockIDs[0]: true, stripeLockIDs[1]: true, stripeLockIDs[EffectKeyStripes-1]: true}, 3)

	held := "rules-effect:held"
	m := &Machine{stripes: map[int]bool{effectKeyStripe(held): true}}
	require.NoError(t, m.LockEffectKeys([]string{held, held}))
	require.NoError(t, m.LockEffectKeys(nil))
	other := ""
	for i := 0; other == ""; i++ {
		if k := fmt.Sprintf("rules-effect:other-%d", i); effectKeyStripe(k) != effectKeyStripe(held) {
			other = k
		}
	}
	assert.ErrorIs(t, m.LockEffectKeys([]string{held, other}), errEffectKeysNotLocked)
}

// The n-th consecutive retry waits min(repeat * 2^(n-1), max(repeat, 1h)).
func TestRetryWait(t *testing.T) {
	for _, c := range []struct {
		repeat time.Duration
		n      int
		want   time.Duration
	}{
		{10 * time.Minute, 1, 10 * time.Minute},
		{10 * time.Minute, 2, 20 * time.Minute},
		{10 * time.Minute, 3, 40 * time.Minute},
		{10 * time.Minute, 4, time.Hour},
		{10 * time.Minute, 60, time.Hour},
		{time.Second, 5, 16 * time.Second},
		{time.Hour, 3, time.Hour},
		{24 * time.Hour, 1, 24 * time.Hour},
		{24 * time.Hour, 4, 24 * time.Hour},
	} {
		assert.Equal(t, c.want, retryWait(c.repeat, c.n), "repeat %s, retry %d", c.repeat, c.n)
	}
}

// At least 3 retries, or max_repeats when higher.
func TestRetryCap(t *testing.T) {
	assert.Equal(t, 3, retryCap(&effectors.RuleAction{}))
	assert.Equal(t, 3, retryCap(&effectors.RuleAction{MaxRepeats: 2}))
	assert.Equal(t, 10, retryCap(&effectors.RuleAction{MaxRepeats: 10}))
}

// A due repeat counts on applied and waiting, stops the repeats on dismissed, waits on an in-progress report up to
// max(repeat, 1h) old, and retries on failed, unknown, a stale in-progress, or no report for
// the current generation.
func TestRepeatOutcome(t *testing.T) {
	gen := func(g int64) *int64 { return &g }
	status := func(s string) *string { return &s }
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	inProgress := func(at *time.Time) effectors.Effect {
		return effectors.Effect{Generation: 2, AppliedGeneration: gen(2), AppliedStatus: status(types.EffectStatusInProgress), AppliedAt: at}
	}
	for _, c := range []struct {
		name   string
		e      effectors.Effect
		repeat time.Duration
		want   int
	}{
		{"no report", effectors.Effect{Generation: 2}, time.Hour, repeatRetries},
		{"earlier generation applied", effectors.Effect{Generation: 2, AppliedGeneration: gen(1), AppliedStatus: status(types.EffectStatusApplied)}, time.Hour, repeatRetries},
		{"undelivered", effectors.Effect{Generation: 2, AppliedGeneration: gen(1), AppliedStatus: status(types.EffectStatusApplied), UndeliveredGeneration: gen(2)}, time.Hour, repeatRetries},
		{"failed", effectors.Effect{Generation: 2, AppliedGeneration: gen(2), AppliedStatus: status(types.EffectStatusFailed)}, time.Hour, repeatRetries},
		{"unknown", effectors.Effect{Generation: 2, AppliedGeneration: gen(2), AppliedStatus: status(types.EffectStatusUnknown)}, time.Hour, repeatRetries},
		{"in-progress", inProgress(ago(10 * time.Minute)), time.Hour, repeatWaits},
		{"in-progress exactly 1h old", inProgress(ago(time.Hour)), 10 * time.Minute, repeatWaits},
		{"in-progress over 1h old, repeat 10m", inProgress(ago(time.Hour + time.Second)), 10 * time.Minute, repeatRetries},
		{"in-progress 23h old, repeat 24h", inProgress(ago(23 * time.Hour)), 24 * time.Hour, repeatWaits},
		{"in-progress over 24h old, repeat 24h", inProgress(ago(25 * time.Hour)), 24 * time.Hour, repeatRetries},
		{"in-progress without a time", inProgress(nil), time.Hour, repeatRetries},
		{"applied", effectors.Effect{Generation: 2, AppliedGeneration: gen(2), AppliedStatus: status(types.EffectStatusApplied)}, time.Hour, repeatCounts},
		{"waiting", effectors.Effect{Generation: 2, AppliedGeneration: gen(2), AppliedStatus: status(types.EffectStatusWaiting)}, time.Hour, repeatCounts},
		{"dismissed", effectors.Effect{Generation: 2, AppliedGeneration: gen(2), AppliedStatus: status(types.EffectStatusDismissed)}, time.Hour, repeatStops},
		{"earlier generation dismissed", effectors.Effect{Generation: 2, AppliedGeneration: gen(1), AppliedStatus: status(types.EffectStatusDismissed)}, time.Hour, repeatRetries},
	} {
		assert.Equal(t, c.want, repeatOutcome(&c.e, c.repeat, now), c.name)
	}
}
