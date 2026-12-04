package rules

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// ErrAgentNotFound and ErrAgentAmbiguous are agent resolution failures.
var (
	ErrAgentNotFound  = errors.New("agent not found")
	ErrAgentAmbiguous = errors.New("agent name is ambiguous")
)

// ResolveAgent resolves a rule action's agent reference: an agent ID, or a name exactly one
// active agent has.
func ResolveAgent(ctx context.Context, db *gorm.DB, ref string) (*relational.Agent, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, ErrAgentNotFound
	}
	db = db.WithContext(ctx)
	if id, err := uuid.Parse(ref); err == nil {
		var agent relational.Agent
		if err := db.First(&agent, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, fmt.Errorf("%w: no agent with ID %s", ErrAgentNotFound, ref)
			}
			return nil, err
		}
		return &agent, nil
	}
	var agents []relational.Agent
	if err := db.Where("name = ? AND is_active", ref).Limit(2).Find(&agents).Error; err != nil {
		return nil, err
	}
	switch len(agents) {
	case 0:
		return nil, fmt.Errorf("%w: no active agent named %q", ErrAgentNotFound, ref)
	case 1:
		return &agents[0], nil
	default:
		return nil, fmt.Errorf("%w: several active agents are named %q; use the agent's ID", ErrAgentAmbiguous, ref)
	}
}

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
