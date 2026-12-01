package rules

import (
	"context"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// RegisteredAction is an effector action as an agent registered it, and whether a fresh
// instance of the agent registered it.
type RegisteredAction struct {
	Action effectors.EffectorAction
	Fresh  bool
}

// LookupEffectorAction finds the effector action an agent registered under name, preferring
// the most recently registered instance. It returns nil when no instance registered it.
// Fresh is true when an instance seen within staleAfter registered it.
func LookupEffectorAction(ctx context.Context, db *gorm.DB, agentID uuid.UUID, name string, staleAfter time.Duration, now time.Time) (*RegisteredAction, error) {
	var rows []struct {
		effectors.EffectorAction
		SeenAt *time.Time
	}
	if err := db.WithContext(ctx).Raw(`
		SELECT ea.*, COALESCE(i.heartbeat_at, i.registered_at) AS seen_at
		FROM ccf_effector_actions ea
		LEFT JOIN ccf_agent_effector_instances i ON i.agent_id = ea.agent_id AND i.instance_id = ea.instance_id
		WHERE ea.agent_id = ? AND ea.name = ?
		ORDER BY COALESCE(i.heartbeat_at, i.registered_at) DESC NULLS LAST`, agentID, name).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("look up effector action: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	out := &RegisteredAction{Action: rows[0].EffectorAction}
	for _, r := range rows {
		if r.SeenAt != nil && !r.SeenAt.Before(now.Add(-staleAfter)) {
			out.Action = r.EffectorAction
			out.Fresh = true
			break
		}
	}
	return out, nil
}
