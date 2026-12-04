package effects

import (
	"fmt"
	"testing"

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
