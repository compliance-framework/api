//go:build integration

package worker

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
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
