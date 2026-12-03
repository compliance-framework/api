package effector

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrAgentNotFound is returned for an agent that doesn't exist.
var ErrAgentNotFound = errors.New("agent not found")

// AgentEffectorView is an agent's effector side, for admins
// (docs/effectors/user-interface.md "Turning an agent into an effector").
type AgentEffectorView struct {
	Agent     uuid.UUID `json:"agent"`
	AgentName string    `json:"agent-name"`
	// BaseURL is where deliveries go ({base-url}/v1/webhook); empty until an admin sets it.
	BaseURL    string `json:"base-url,omitempty"`
	WebhookURL string `json:"webhook-url,omitempty"`
	// Status is not-set, pending-verify, ready or failing.
	Status          string                 `json:"status"`
	VerifiedAt      *time.Time             `json:"verified-at,omitempty"`
	VerifiedKid     string                 `json:"verified-kid,omitempty"`
	ResyncRequested bool                   `json:"resync-requested"`
	Instances       []EffectorInstanceView `json:"instances"`
	Actions         []EffectorActionView   `json:"actions"`
	UsedBy          []RuleActionUseView    `json:"used-by"`
	Deliveries      EffectorDeliveriesView `json:"deliveries"`
	DeliveryKeys    []types.DeliveryKey    `json:"delivery-keys"`
}

// EffectorInstanceView is one registered instance.
type EffectorInstanceView struct {
	InstanceID   uuid.UUID  `json:"instance-id"`
	Version      string     `json:"version,omitempty"`
	Revision     int64      `json:"revision"`
	RegisteredAt time.Time  `json:"registered-at"`
	HeartbeatAt  *time.Time `json:"heartbeat-at,omitempty"`
	HeldDigest   string     `json:"held-digest,omitempty"`
	// Fresh: seen within the API's instance stale-after window.
	Fresh bool `json:"fresh"`
}

// EffectorActionView is an effector action as the agent's freshest instance registered it.
type EffectorActionView struct {
	Name          string                       `json:"name"`
	Description   string                       `json:"description,omitempty"`
	Plugin        string                       `json:"plugin"`
	Effect        string                       `json:"effect"`
	RuleKinds     []string                     `json:"rule-kinds"`
	Targets       types.EffectorActionTargets  `json:"targets"`
	TargetSchemes []types.EffectorTargetScheme `json:"target-schemes"`
	OnClear       string                       `json:"on-clear,omitempty"`
	Fresh         bool                         `json:"fresh"`
}

// RuleActionUseView is a rule action that uses the agent.
type RuleActionUseView struct {
	RuleID         uuid.UUID `json:"rule-id"`
	RuleName       string    `json:"rule-name"`
	RuleActionID   uuid.UUID `json:"rule-action-id"`
	EffectorAction string    `json:"effector-action"`
	Status         string    `json:"status"`
}

// EffectorDeliveriesView summarizes the last 24 hours of deliveries.
type EffectorDeliveriesView struct {
	Attempts  int64 `json:"attempts"`
	Delivered int64 `json:"delivered"`
	Failed    int64 `json:"failed"`
}

// RuleRef names a rule.
type RuleRef struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

func (s *Service) loadAgent(ctx context.Context, agentID uuid.UUID) (*relational.Agent, error) {
	var agent relational.Agent
	if err := s.db.WithContext(ctx).First(&agent, "id = ?", agentID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrAgentNotFound
		}
		return nil, err
	}
	return &agent, nil
}

// lockLiveAgent share-locks the agent's row in tx, ErrAgentNotFound when it's gone (deleted,
// or deleted by a transaction this one waited for). A write of the agent's effector side
// takes it before any effector row: an agent delete locks the agent's row first (FOR UPDATE)
// and then drops its effector side, so the write either commits before the delete or waits
// for it and finds the agent gone, never re-creating a row for a deleted agent.
func lockLiveAgent(tx *gorm.DB, agentID uuid.UUID) error {
	err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Select("id").Take(&relational.Agent{}, "id = ?", agentID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrAgentNotFound
	}
	return err
}

// SetBaseURL sets the agent's base URL (https only unless insecure webhooks are allowed). A
// new or changed URL resets the effector to pending-verify and enqueues verification.
func (s *Service) SetBaseURL(ctx context.Context, agentID uuid.UUID, raw string) (*AgentEffectorView, error) {
	if _, err := s.loadAgent(ctx, agentID); err != nil {
		return nil, err
	}
	normalized, err := CheckBaseURL(raw, s.allowInsecure)
	if err != nil {
		return nil, &ValidationError{Fields: map[string]any{"base-url": err.Error()}}
	}
	now := s.now().UTC()
	changed := false
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockLiveAgent(tx, agentID); err != nil {
			return err
		}
		var ae effectors.AgentEffector
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&ae, "agent_id = ?", agentID).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			changed = true
			return tx.Create(&effectors.AgentEffector{AgentID: agentID, BaseURL: normalized, Status: effectors.AgentEffectorPendingVerify, CreatedAt: now, UpdatedAt: now}).Error
		case err != nil:
			return err
		case ae.BaseURL == normalized && ae.Status != effectors.AgentEffectorNotSet:
			return nil
		}
		changed = true
		return tx.Model(&effectors.AgentEffector{}).Where("agent_id = ?", agentID).Updates(map[string]any{
			"base_url": normalized, "status": effectors.AgentEffectorPendingVerify,
			"verified_at": nil, "verified_kid": nil, "updated_at": now,
		}).Error
	})
	if err != nil {
		return nil, err
	}
	if changed {
		s.enqueueVerify(ctx, agentID)
	}
	return s.View(ctx, agentID)
}

// RequestResync asks the agent to fetch every effect again on its next heartbeat.
func (s *Service) RequestResync(ctx context.Context, agentID uuid.UUID) error {
	if _, err := s.loadAgent(ctx, agentID); err != nil {
		return err
	}
	now := s.now().UTC()
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockLiveAgent(tx, agentID); err != nil {
			return err
		}
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "agent_id"}},
			DoUpdates: clause.Assignments(map[string]any{"resync_requested": true, "updated_at": now}),
		}).Create(&effectors.AgentEffector{AgentID: agentID, Status: effectors.AgentEffectorNotSet, ResyncRequested: true, CreatedAt: now, UpdatedAt: now}).Error
	})
}

// View returns the agent's effector side.
func (s *Service) View(ctx context.Context, agentID uuid.UUID) (*AgentEffectorView, error) {
	agent, err := s.loadAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	db := s.db.WithContext(ctx)
	now := s.now()
	out := &AgentEffectorView{
		Agent: agentID, AgentName: agent.Name, Status: effectors.AgentEffectorNotSet,
		Instances: []EffectorInstanceView{}, Actions: []EffectorActionView{}, UsedBy: []RuleActionUseView{},
		DeliveryKeys: s.DeliveryKeys(),
	}
	ae, err := s.agentEffector(ctx, s.db, agentID)
	if err != nil {
		return nil, err
	}
	if ae != nil {
		out.BaseURL, out.Status, out.VerifiedAt, out.ResyncRequested = ae.BaseURL, ae.Status, ae.VerifiedAt, ae.ResyncRequested
		if ae.BaseURL != "" {
			out.WebhookURL = WebhookURL(ae.BaseURL)
		}
		if ae.VerifiedKid != nil {
			out.VerifiedKid = *ae.VerifiedKid
		}
	}

	var instances []effectors.AgentEffectorInstance
	if err := db.Where("agent_id = ?", agentID).Find(&instances).Error; err != nil {
		return nil, err
	}
	seenAt := map[uuid.UUID]time.Time{}
	for _, i := range instances {
		seen := i.RegisteredAt
		if i.HeartbeatAt != nil && i.HeartbeatAt.After(seen) {
			seen = *i.HeartbeatAt
		}
		seenAt[i.InstanceID] = seen
		v := EffectorInstanceView{
			InstanceID: i.InstanceID, Version: i.Version, Revision: i.Revision, RegisteredAt: i.RegisteredAt,
			HeartbeatAt: i.HeartbeatAt, Fresh: !seen.Before(now.Add(-s.staleAfter)),
		}
		if i.HeldDigest != nil {
			v.HeldDigest = *i.HeldDigest
		}
		out.Instances = append(out.Instances, v)
	}
	sort.Slice(out.Instances, func(a, b int) bool {
		return seenAt[out.Instances[a].InstanceID].After(seenAt[out.Instances[b].InstanceID])
	})

	var actions []effectors.EffectorAction
	if err := db.Where("agent_id = ?", agentID).Find(&actions).Error; err != nil {
		return nil, err
	}
	// One per name, from the most recently seen instance.
	best := map[string]effectors.EffectorAction{}
	for _, a := range actions {
		if cur, ok := best[a.Name]; !ok || seenAt[a.InstanceID].After(seenAt[cur.InstanceID]) {
			best[a.Name] = a
		}
	}
	for _, a := range best {
		out.Actions = append(out.Actions, EffectorActionView{
			Name: a.Name, Description: a.Description, Plugin: a.Plugin, Effect: a.Effect,
			RuleKinds: nonNilSlice([]string(a.RuleKinds)), Targets: a.Targets.Data(),
			TargetSchemes: nonNilSlice([]types.EffectorTargetScheme(a.TargetSchemes)), OnClear: a.OnClear,
			Fresh: !seenAt[a.InstanceID].Before(now.Add(-s.staleAfter)),
		})
	}
	sort.Slice(out.Actions, func(a, b int) bool { return out.Actions[a].Name < out.Actions[b].Name })

	if err := db.Raw(`
		SELECT r.id AS rule_id, r.name AS rule_name, a.id AS rule_action_id, a.effector_action, a.status
		FROM ccf_rule_actions a JOIN ccf_rules r ON r.id = a.rule_id
		WHERE a.agent_id = ? AND a.deleted_at IS NULL AND r.deleted_at IS NULL
		ORDER BY r.name, a.id`, agentID).Scan(&out.UsedBy).Error; err != nil {
		return nil, err
	}
	if out.UsedBy == nil {
		out.UsedBy = []RuleActionUseView{}
	}

	if err := db.Raw(`
		SELECT COUNT(*) AS attempts,
			COUNT(*) FILTER (WHERE d.status_code BETWEEN 200 AND 299 OR d.status_code = 409) AS delivered,
			COUNT(*) FILTER (WHERE d.status_code IS NULL OR NOT (d.status_code BETWEEN 200 AND 299 OR d.status_code = 409)) AS failed
		FROM ccf_effect_deliveries d JOIN ccf_effects e ON e.id = d.effect_id
		WHERE e.agent_id = ? AND d.at >= ?`, agentID, now.Add(-24*time.Hour)).Scan(&out.Deliveries).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// RulesUsingAgent lists the (live) rules with an action on the agent.
func RulesUsingAgent(ctx context.Context, db *gorm.DB, agentID uuid.UUID) ([]RuleRef, error) {
	var out []RuleRef
	err := db.WithContext(ctx).Raw(`
		SELECT DISTINCT r.id, r.name FROM ccf_rules r JOIN ccf_rule_actions a ON a.rule_id = r.id
		WHERE a.agent_id = ? AND a.deleted_at IS NULL AND r.deleted_at IS NULL
		ORDER BY r.name, r.id`, agentID).Scan(&out).Error
	return out, err
}

// DeleteAgentEffector removes an agent's effector side: its registrations and actions, its
// base URL, and its own effects (the agent can no longer be reached or trusted, so they're
// dropped rather than cleared). The caller holds the agent's row (DeleteAgent), which a
// registration takes first (Register).
//
// It locks the effects in id order before deleting them, the order a rule change locks a
// rule's effects in (Clear): the caller locks the rules using the agent, but a rule whose
// action on the agent was deleted or repointed can still have effects of the agent, and
// deleting them in scan order could deadlock with its Clear. It deletes the instances before
// their actions, the order Register and PruneInstances take them in.
func DeleteAgentEffector(tx *gorm.DB, agentID uuid.UUID) error {
	var ids []uuid.UUID
	if err := tx.Model(&effectors.Effect{}).Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("agent_id = ?", agentID).Order("id").Pluck("id", &ids).Error; err != nil {
		return err
	}
	for _, model := range []any{&effectors.Effect{}, &effectors.AgentEffectorInstance{}, &effectors.EffectorAction{}, &effectors.AgentEffector{}} {
		if err := tx.Where("agent_id = ?", agentID).Delete(model).Error; err != nil {
			return err
		}
	}
	return nil
}
