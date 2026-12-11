//go:build integration

package worker

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"gorm.io/datatypes"
)

// A rules.backfill job an older API enqueued on the rules queue still runs after the upgrade
// moved backfills to their own queue: River runs a job on the queue stored with it, and
// workers are registered by kind, not by queue.
func (s *EffectorsPipelineSuite) TestBackfillEnqueuedOnTheRulesQueueStillRuns() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg := &config.Config{Effector: &config.EffectorConfig{SigningKeyPath: "/loaded-by-the-test", DeliveryTimeout: time.Second}}
	svc := StartEffectorsForTest(s.T(), s.DB, cfg, newTestSigner(s.T()))

	rule := effectors.Rule{Name: "every stream", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}
	s.Require().NoError(s.DB.Create(&rule).Error)
	now := time.Now().UTC()
	for range 2 {
		s.Require().NoError(s.DB.Create(&relational.Evidence{
			UUID: uuid.New(), Title: "stream", Start: now.Add(-time.Minute), End: now,
			Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
		}).Error)
	}

	res, err := svc.effectorRT.scheduler.client.Insert(ctx, rules.BackfillArgs{RuleID: rule.ID}, &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 5})
	s.Require().NoError(err)
	s.Equal(RulesQueue, res.Job.Queue)
	s.waitFor(ctx, "the backfill on the rules queue", func() bool {
		job, err := svc.effectorRT.scheduler.client.JobGet(ctx, res.Job.ID)
		s.Require().NoError(err)
		return job.State == rivertype.JobStateCompleted
	})
	var matches int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Where("rule_id = ?", rule.ID).Count(&matches).Error)
	s.Equal(int64(2), matches, "the backfill evaluated every stream")
}

// With an update debounce, subjects entering an active effect in a burst reach the agent as
// one updated delivery of the latest generation, carrying every subject that entered.
func (s *EffectorsPipelineSuite) TestUpdatesAreCoalesced() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	signer := newTestSigner(s.T())
	agentSrv := newFakeAgent(signer.DeliveryKeys())
	defer agentSrv.Close()
	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	now := time.Now()
	instance := uuid.New()
	s.Require().NoError(s.DB.Create(&effectors.AgentEffectorInstance{AgentID: *agent.ID, InstanceID: instance, RegisteredAt: now, HeartbeatAt: &now}).Error)
	s.Require().NoError(s.DB.Create(&effectors.EffectorAction{
		AgentID: *agent.ID, InstanceID: instance, Name: "notify-owner", Plugin: "slack", Effect: "notify",
		RuleKinds:     datatypes.NewJSONSlice([]string{"state"}),
		Targets:       datatypes.NewJSONType(types.EffectorActionTargets{Include: []string{"slack-user:*"}}),
		TargetSchemes: datatypes.NewJSONSlice([]types.EffectorTargetScheme{{Name: "slack-user", ValuePattern: "U[A-Z0-9]+"}}),
	}).Error)
	s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *agent.ID, BaseURL: agentSrv.URL, Status: effectors.AgentEffectorReady}).Error)
	target := "slack-user:UALICE"
	rule := effectors.Rule{Name: "every stream", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetIdentity: &target}}}
	s.Require().NoError(s.DB.Create(&rule).Error)

	cfg := &config.Config{Effector: &config.EffectorConfig{SigningKeyPath: "/loaded-by-the-test", DeliveryTimeout: time.Second, UpdateDebounce: time.Second}}
	svc := StartEffectorsForTest(s.T(), s.DB, cfg, signer)
	engine := svc.effectorRT.engine
	streams := make([]uuid.UUID, 4)
	for i := range streams {
		streams[i] = uuid.New()
		s.Require().NoError(s.DB.Create(&relational.Evidence{
			UUID: streams[i], Title: "stream", Start: now.Add(-time.Minute), End: now,
			Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
		}).Error)
	}
	// The first stream activates the effect (delivered at once, unless the updates already
	// superseded it); the others update it.
	for _, stream := range streams {
		s.Require().NoError(engine.EvaluateSubject(ctx, effectors.SourceEvidence, stream))
	}
	effect := s.waitForEffect(ctx, target, effectors.EffectStateActive)
	s.Equal(int64(4), effect.Generation, "a generation per change")
	s.waitFor(ctx, "the coalesced update", func() bool {
		var delivered int64
		s.Require().NoError(s.DB.Model(&effectors.EffectDelivery{}).Where("effect_id = ? AND generation = 4", effect.ID).Count(&delivered).Error)
		return delivered > 0
	})
	var deliveries []int64
	s.Require().NoError(s.DB.Model(&effectors.EffectDelivery{}).Where("effect_id = ?", effect.ID).Order("generation").Pluck("generation", &deliveries).Error)
	s.NotContains(deliveries, int64(2), "an update coalesced into the latest is never sent")
	s.NotContains(deliveries, int64(3))
	agentSrv.mu.Lock()
	last := agentSrv.hooks[len(agentSrv.hooks)-1].Effect
	agentSrv.mu.Unlock()
	s.Equal(effects.TransitionUpdated, last.Transition)
	s.Equal(int64(4), last.Generation, "the latest generation")
	s.Len(last.Trigger.Subjects, 4)
	s.Len(last.Trigger.Changes.Entered, 4, "no report from the agent yet: every subject that entered")
}
