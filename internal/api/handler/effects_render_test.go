package handler

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A generation whose delivery gave up is shown as delivery-failed, next to (not in place of)
// the agent's last report.
func TestRenderEffectShowsDeliveryFailed(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	applied, status := int64(1), "applied"
	undelivered, reason := int64(2), "delivery retries ran out after 24h"
	out := renderEffect(effectors.Effect{
		Generation: 2, AppliedGeneration: &applied, AppliedStatus: &status, AppliedAt: &at,
		UndeliveredGeneration: &undelivered, UndeliveredAt: &at, UndeliveredReason: &reason,
	}, nil)
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(raw, &got))
	assert.Equal(t, map[string]any{"generation": float64(2), "at": "2026-12-03T10:00:00Z", "reason": reason}, got["delivery-failed"])
	assert.Equal(t, float64(1), got["applied"].(map[string]any)["generation"])
	assert.Equal(t, "applied", got["applied"].(map[string]any)["status"])

	out = renderEffect(effectors.Effect{Generation: 2, AppliedGeneration: &undelivered, AppliedStatus: &status}, nil)
	assert.Nil(t, out.DeliveryFailed, "nothing failed")
}
