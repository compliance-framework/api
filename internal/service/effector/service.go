package effector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/pkg/effector/params"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrBaseURLMismatch: a registration's base URL differs from the one the admin set, or none
// is set (409).
var ErrBaseURLMismatch = errors.New("base URL mismatch")

// Service is the API side of agents' effectors: their registrations (and the status of the
// rule actions that use them), the effects they hold, their status reports and the
// heartbeat's effector block.
type Service struct {
	db            *gorm.DB
	signer        *Signer
	jobs          Jobs
	instances     *agentcfg.Service
	staleAfter    time.Duration
	allowInsecure bool
	webBaseURL    string
	logger        *zap.SugaredLogger
	now           func() time.Time
}

// NewService builds the service. signer may be nil (effectors off: no delivery keys); jobs
// may be nil (verification isn't enqueued).
func NewService(db *gorm.DB, cfg *config.Config, signer *Signer, jobs Jobs, instances *agentcfg.Service, logger *zap.SugaredLogger) *Service {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	s := &Service{db: db, signer: signer, jobs: jobs, instances: instances, logger: logger, now: time.Now}
	s.staleAfter = config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg != nil {
		if cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
			s.staleAfter = cfg.Agents.InstanceStaleAfter
		}
		s.webBaseURL = strings.TrimRight(cfg.WebBaseURL, "/")
		if cfg.Effector != nil {
			s.allowInsecure = cfg.Effector.AllowInsecureWebhooks
		}
	}
	return s
}

// WithClock sets the clock (tests).
func (s *Service) WithClock(now func() time.Time) *Service {
	s.now = now
	return s
}

// DeliveryKeys are the public delivery keys (empty when effectors are off).
func (s *Service) DeliveryKeys() []types.DeliveryKey {
	return s.signer.DeliveryKeys()
}

func (s *Service) enqueueVerify(ctx context.Context, agentID uuid.UUID) {
	if s.jobs == nil {
		return
	}
	if err := s.jobs.EnqueueEffectorVerify(ctx, agentID); err != nil {
		s.logger.Warnw("Failed to enqueue effector verification", "agent_id", agentID, "error", err)
	}
}

// needsVerify reports whether an agent effector should be (re)verified: it's pending, or
// was verified with another key than the current one.
func (s *Service) needsVerify(ae *effectors.AgentEffector) bool {
	if ae == nil || ae.BaseURL == "" || s.signer == nil {
		return false
	}
	if ae.Status == effectors.AgentEffectorPendingVerify {
		return true
	}
	return ae.Status != effectors.AgentEffectorNotSet && (ae.VerifiedKid == nil || *ae.VerifiedKid != s.signer.CurrentKid())
}

func (s *Service) agentEffector(ctx context.Context, db *gorm.DB, agentID uuid.UUID) (*effectors.AgentEffector, error) {
	var ae effectors.AgentEffector
	err := db.WithContext(ctx).First(&ae, "agent_id = ?", agentID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ae, nil
}

// bodyDigest is the registration body's digest: the same body gets the same revision.
func bodyDigest(reg types.EffectorRegistration) (string, error) {
	raw, err := json.Marshal(reg)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Register stores an instance's effector registration (wire-interface.md, "Registration"). It
// makes the body storable (StorableRegistration, a *MalformedError), validates it (a
// *ValidationError), upserts the agent instance (agentcfg.ErrInstanceLimit at the cap), stores
// the instance's actions, re-checks the agent's rule actions, and compares the base URL with
// the admin's: on a mismatch the actions stay stored and ErrBaseURLMismatch is returned. While
// the agent's effector is pending verification it enqueues effector.verify. It fails with
// ErrAgentNotFound when the agent was deleted meanwhile.
//
// Lock order: the agent's row (shared, lockLiveAgent), then the instance's row, then its
// actions. Deleting the agent locks its row first (DeleteAgentEffector), so the two never
// interleave, and PruneInstances takes the instance before its actions, skipping one a
// registration holds. SetBaseURL takes the agent's row the same way before the agent's
// effector row. Last, RecheckRuleActions updates the agent's rule actions in id
// order, the order DeleteAgent locks the actions of the rules it deletes in.
func (s *Service) Register(ctx context.Context, agentID uuid.UUID, credentialID *uuid.UUID, instanceID uuid.UUID, reg types.EffectorRegistration) (*types.EffectorRegistrationResult, error) {
	reg, err := StorableRegistration(reg)
	if err != nil {
		return nil, err
	}
	if err := ValidateRegistration(reg); err != nil {
		return nil, err
	}
	var normalized string
	if reg.BaseURL != "" {
		n, err := targets.NormalizeBaseURL(reg.BaseURL)
		if err != nil {
			return nil, &ValidationError{Fields: map[string]any{"base-url": err.Error()}}
		}
		normalized = n
	}
	digest, err := bodyDigest(reg)
	if err != nil {
		return nil, err
	}
	if s.instances != nil {
		err := s.instances.TouchFromEffectorRegistration(ctx, agentID, credentialID, instanceID)
		if errors.Is(err, agentcfg.ErrNotFound) {
			return nil, ErrAgentNotFound
		}
		if err != nil {
			return nil, err
		}
	}

	now := s.now().UTC()
	var revision int64
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// The agent's row first: an agent delete either commits before (the registration
		// fails, re-creating nothing for the deleted agent) or waits for this transaction.
		if err := lockLiveAgent(tx, agentID); err != nil {
			return err
		}
		var inst effectors.AgentEffectorInstance
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&inst, "agent_id = ? AND instance_id = ?", agentID, instanceID).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			revision = 1
			inst = effectors.AgentEffectorInstance{AgentID: agentID, InstanceID: instanceID, Revision: 1, BodyDigest: digest, Version: reg.Version, RegisteredAt: now}
			if err := tx.Create(&inst).Error; err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			revision = inst.Revision
			if inst.BodyDigest != digest {
				revision++
			}
			if err := tx.Model(&effectors.AgentEffectorInstance{}).Where("agent_id = ? AND instance_id = ?", agentID, instanceID).
				Updates(map[string]any{"revision": revision, "body_digest": digest, "version": reg.Version, "registered_at": now}).Error; err != nil {
				return err
			}
		}
		if err := tx.Where("agent_id = ? AND instance_id = ?", agentID, instanceID).Delete(&effectors.EffectorAction{}).Error; err != nil {
			return err
		}
		rows := make([]effectors.EffectorAction, 0, len(reg.Actions))
		for _, a := range reg.Actions {
			schema, defaults, locked, err := encodeActionParams(a.Params)
			if err != nil {
				return err
			}
			rows = append(rows, effectors.EffectorAction{
				ParamsSchema: schema, ParamsDefaults: defaults, ParamsLocked: locked,
				AgentID: agentID, InstanceID: instanceID, Name: a.Name, Plugin: a.Plugin, Effect: a.Effect,
				RuleKinds:          datatypes.NewJSONSlice(nonNilSlice(a.RuleKinds)),
				Targets:            datatypes.NewJSONType(types.EffectorActionTargets{Include: nonNilSlice(a.Targets.Include), Exclude: nonNilSlice(a.Targets.Exclude)}),
				TargetSchemes:      datatypes.NewJSONSlice(nonNilSlice(a.TargetSchemes)),
				OnClear:            a.OnClear,
				Description:        a.Description,
				PublishTargets:     a.PublishTargets,
				SupportsExceptions: a.SupportsExceptions,
				Observations:       datatypes.NewJSONSlice(nonNilSlice(a.Observations)),
			})
		}
		if len(rows) > 0 {
			if err := tx.Create(&rows).Error; err != nil {
				return err
			}
		}
		return s.RecheckRuleActions(ctx, tx, agentID)
	})
	if err != nil {
		return nil, err
	}

	ae, err := s.agentEffector(ctx, s.db, agentID)
	if err != nil {
		return nil, err
	}
	switch {
	case ae == nil || ae.BaseURL == "":
		return nil, fmt.Errorf("%w: no base URL is set for this agent; an admin sets it with PUT /api/admin/agents/{id}/effector", ErrBaseURLMismatch)
	case normalized != ae.BaseURL:
		return nil, fmt.Errorf("%w: the instance's base URL %q differs from the agent's %q", ErrBaseURLMismatch, reg.BaseURL, ae.BaseURL)
	}
	if s.needsVerify(ae) {
		s.enqueueVerify(ctx, agentID)
	}
	return &types.EffectorRegistrationResult{Revision: revision, DeliveryKeys: s.DeliveryKeys()}, nil
}

// encodeActionParams encodes a registered action's params for its columns; each is null when
// not set.
func encodeActionParams(p *types.EffectorActionParams) (schema, defaults, locked datatypes.JSON, err error) {
	if p == nil {
		return nil, nil, nil, nil
	}
	if !params.IsEmpty(p.Schema) {
		schema = datatypes.JSON(p.Schema)
	}
	if defaults, err = effectors.EncodeParams(p.Defaults); err != nil {
		return nil, nil, nil, err
	}
	if len(p.Locked) > 0 {
		raw, err := json.Marshal(p.Locked)
		if err != nil {
			return nil, nil, nil, err
		}
		locked = datatypes.JSON(raw)
	}
	return schema, defaults, locked, nil
}

// RecheckRuleActions sets each of the agent's rule actions ok when a fresh instance registers
// its effector action and the rule action's params still match the registered schema and
// locks, degraded otherwise. It updates them in id order: a rule action is locked by every
// writer in that order (DeleteAgent locks the actions of the rules it deletes the same way),
// so a registration can't deadlock with the delete of another agent sharing its rules.
func (s *Service) RecheckRuleActions(ctx context.Context, tx *gorm.DB, agentID uuid.UUID) error {
	var actions []effectors.RuleAction
	if err := tx.WithContext(ctx).Where("agent_id = ?", agentID).Order("id").Find(&actions).Error; err != nil {
		return err
	}
	lookedUp := map[string]*rules.RegisteredAction{}
	for _, a := range actions {
		registered, seen := lookedUp[a.EffectorAction]
		if !seen {
			var err error
			registered, err = rules.LookupEffectorAction(ctx, tx, agentID, a.EffectorAction, s.staleAfter, s.now())
			if err != nil {
				return err
			}
			lookedUp[a.EffectorAction] = registered
		}
		ok := registered != nil && registered.Fresh && rules.ParamsMatch(&registered.Action, a.Params)
		status := effectors.RuleActionStatusDegraded
		if ok {
			status = effectors.RuleActionStatusOK
		}
		if status != a.Status {
			if err := tx.Model(&effectors.RuleAction{}).Where("id = ?", a.ID).Update("status", status).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Jobs enqueues effector jobs for the API: verification (registration, heartbeats) and
// deliveries (an admin's redeliver). The worker service implements it.
type Jobs interface {
	EnqueueEffectorVerify(ctx context.Context, agentID uuid.UUID) error
	EnqueueEffectDeliver(ctx context.Context, d effects.DeliverArgs) error
}
