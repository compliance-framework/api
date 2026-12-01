package effects

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestTickAtRoundsUpToTheSecond(t *testing.T) {
	base := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	assert.Equal(t, base, tickAt(base))
	assert.Equal(t, base.Add(time.Second), tickAt(base.Add(time.Millisecond)))
	assert.Equal(t, base.Add(time.Second), tickAt(base.Add(999*time.Millisecond)))
	assert.Equal(t, time.UTC, tickAt(base.In(time.FixedZone("x", 3600))).Location())
}

func TestEarliestTicks(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	base := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	var o Outcome
	assert.True(t, o.Empty())
	o.tick(a, base.Add(time.Hour))
	o.tick(b, base.Add(2*time.Hour))
	o.tick(a, base.Add(time.Minute))
	o.tick(a, base.Add(2*time.Minute))
	assert.False(t, o.Empty())
	assert.Equal(t, []TickArgs{{EffectID: a, At: base.Add(time.Minute)}, {EffectID: b, At: base.Add(2 * time.Hour)}}, o.earliestTicks(),
		"one tick per effect, the earliest, in first-seen order")

	var d Outcome
	d.deliver(a, 3)
	assert.False(t, d.Empty())
	assert.Equal(t, []DeliverArgs{{EffectID: a, Generation: 3}}, d.Deliveries)
	var none *Outcome
	assert.True(t, none.Empty())
}
