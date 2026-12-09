//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/compliance-framework/api/sdk/types"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func TestDomainEventsDispatchIntegration(t *testing.T) {
	suite.Run(t, new(DomainEventsDispatchSuite))
}

type DomainEventsDispatchSuite struct {
	tests.IntegrationTestSuite
}

func (s *DomainEventsDispatchSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *DomainEventsDispatchSuite) newWorker() *DomainEventsDispatchWorker {
	workers := river.NewWorkers()
	river.AddWorker(workers, &RulesEvaluateSubjectWorker{})
	river.AddWorker(workers, &RulesEvaluateExpiryWorker{})
	river.AddWorker(workers, &RulesBackfillWorker{})
	river.AddWorker(workers, &RulesComponentsChangedWorker{})
	river.AddWorker(workers, &EffectsTickWorker{})
	river.AddWorker(workers, &EffectsDeliverWorker{})
	river.AddWorker(workers, &EffectsDeliverLatestWorker{})
	pool, client := newTestRiver(s.T(), s.DB, workers)
	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)
	w := NewDomainEventsDispatchWorker(pool, nil)
	w.inserter = client
	return w
}

func (s *DomainEventsDispatchSuite) evaluateJobs() []rules.EvaluateSubjectArgs {
	var rows []struct {
		Kind  string
		Queue string
		Args  []byte
	}
	s.Require().NoError(s.DB.Raw(`SELECT kind, queue, args FROM river_job ORDER BY id`).Scan(&rows).Error)
	var out []rules.EvaluateSubjectArgs
	for _, row := range rows {
		s.Equal(rules.JobKindEvaluateSubject, row.Kind)
		s.Equal(RulesQueue, row.Queue)
		var args rules.EvaluateSubjectArgs
		s.Require().NoError(json.Unmarshal(row.Args, &args))
		out = append(out, args)
	}
	return out
}

func (s *DomainEventsDispatchSuite) TestDispatchFoldsSubjectsAndMarksProcessed() {
	w := s.newWorker()
	s.Require().NoError(s.DB.Create(&effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}).Error)

	a, b := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{a, b, a, a} {
		s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, id))
	}

	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))

	jobs := s.evaluateJobs()
	s.Require().Len(jobs, 2)
	s.ElementsMatch([]uuid.UUID{a, b}, []uuid.UUID{jobs[0].SubjectID, jobs[1].SubjectID})
	s.Equal(effectors.SourceEvidence, jobs[0].Source)

	var unprocessed int64
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Count(&unprocessed).Error)
	s.Zero(unprocessed)

	// A second run finds nothing to do.
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 2)
}

func (s *DomainEventsDispatchSuite) TestDispatchWithoutEnabledRulesOnlyMarksProcessed() {
	w := s.newWorker()
	s.Require().NoError(s.DB.Create(&effectors.Rule{Name: "off", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: false}).Error)
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, uuid.New()))

	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))

	s.Empty(s.evaluateJobs())
	var unprocessed int64
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Count(&unprocessed).Error)
	s.Zero(unprocessed)
}

func (s *DomainEventsDispatchSuite) jobs() []struct {
	Kind        string
	Queue       string
	Args        []byte
	ScheduledAt time.Time
} {
	var rows []struct {
		Kind        string
		Queue       string
		Args        []byte
		ScheduledAt time.Time
	}
	s.Require().NoError(s.DB.Raw(`SELECT kind, queue, args, scheduled_at FROM river_job ORDER BY id`).Scan(&rows).Error)
	return rows
}

func (s *DomainEventsDispatchSuite) unprocessed() int64 {
	var n int64
	s.Require().NoError(s.DB.Model(&effectors.DomainEvent{}).Where("processed_at IS NULL").Count(&n).Error)
	return n
}

// Engine job rows left in the outbox (the enqueue after commit failed) become their jobs.
func (s *DomainEventsDispatchSuite) TestDispatchEnqueuesEngineJobs() {
	w := s.newWorker()
	effectID, ruleID, actionID := uuid.New(), uuid.New(), uuid.New()
	at := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	_, err := outbox.WriteJob(s.DB, effectors.DomainEventEffectTick, effectID, effects.TickPayload{At: at}, time.Now())
	s.Require().NoError(err)
	_, err = outbox.WriteJob(s.DB, effectors.DomainEventEffectDeliver, effectID, effects.DeliverPayload{Generation: 3}, time.Now())
	s.Require().NoError(err)
	_, err = outbox.WriteJob(s.DB, effectors.DomainEventRuleBackfill, ruleID, effects.BackfillPayload{RuleActionID: &actionID}, time.Now())
	s.Require().NoError(err)
	_, err = outbox.WriteJob(s.DB, effectors.DomainEventEffectDeliver, effectID, effects.DeliverPayload{Generation: 3, Resend: 7}, time.Now())
	s.Require().NoError(err)

	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))

	jobs := s.jobs()
	s.Require().Len(jobs, 4)
	var tick effects.TickArgs
	s.Equal(effects.JobKindTick, jobs[0].Kind)
	s.Require().NoError(json.Unmarshal(jobs[0].Args, &tick))
	s.Equal(effectID, tick.EffectID)
	s.True(jobs[0].ScheduledAt.Equal(at), "the tick is scheduled at its time")
	var deliver effects.DeliverArgs
	s.Equal(effects.JobKindDeliver, jobs[1].Kind)
	s.Require().NoError(json.Unmarshal(jobs[1].Args, &deliver))
	s.Equal(effects.DeliverArgs{EffectID: effectID, Generation: 3}, deliver)
	var backfill rules.BackfillArgs
	s.Equal(rules.JobKindBackfill, jobs[2].Kind)
	s.Equal(RulesBackfillQueue, jobs[2].Queue)
	s.Require().NoError(json.Unmarshal(jobs[2].Args, &backfill))
	s.Equal(ruleID, backfill.RuleID)
	s.Equal(actionID, *backfill.RuleActionID)
	var resend effects.DeliverArgs
	s.Require().NoError(json.Unmarshal(jobs[3].Args, &resend))
	s.Equal(effects.DeliverArgs{EffectID: effectID, Generation: 3, Resend: 7}, resend, "a re-send keeps its resend")
	s.Zero(s.unprocessed())
}

// Identical engine job rows in one batch (a tick of one effect at one time, a delivery of one
// generation) are one job. Inserted together, River's unique insert would fail the whole
// statement (SQLSTATE 21000) and with it every later dispatch.
func (s *DomainEventsDispatchSuite) TestDispatchFoldsIdenticalEngineJobs() {
	w := s.newWorker()
	s.Require().NoError(s.DB.Create(&effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}).Error)
	effectID, subject := uuid.New(), uuid.New()
	at := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	for range 2 {
		_, err := outbox.WriteJob(s.DB, effectors.DomainEventEffectTick, effectID, effects.TickPayload{At: at}, time.Now())
		s.Require().NoError(err)
		_, err = outbox.WriteJob(s.DB, effectors.DomainEventEffectDeliver, effectID, effects.DeliverPayload{Generation: 4}, time.Now())
		s.Require().NoError(err)
	}
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, subject))

	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))

	s.Zero(s.unprocessed(), "every row processed, folded ones included")
	kinds := map[string]int{}
	for _, j := range s.jobs() {
		kinds[j.Kind]++
	}
	s.Equal(map[string]int{effects.JobKindTick: 1, effects.JobKindDeliver: 1, rules.JobKindEvaluateSubject: 1}, kinds)
}

func (s *DomainEventsDispatchSuite) writeExpiry(subject uuid.UUID, at time.Time) {
	_, err := outbox.WriteJob(s.DB, effectors.DomainEventSubjectExpiry, subject, effects.ExpiryPayload{Source: effectors.SourceEvidence, At: at}, time.Now())
	s.Require().NoError(err)
}

func (s *DomainEventsDispatchSuite) expiryJobs() (args []rules.EvaluateExpiryArgs, scheduled []time.Time) {
	for _, j := range s.jobs() {
		if j.Kind != rules.JobKindEvaluateExpiry {
			continue
		}
		var a rules.EvaluateExpiryArgs
		s.Require().NoError(json.Unmarshal(j.Args, &a))
		args = append(args, a)
		scheduled = append(scheduled, j.ScheduledAt)
	}
	return args, scheduled
}

// Expiry rows become one rules.evaluate-expiry job per subject, scheduled at the earliest
// expiry asked for: a job scheduled later is brought forward (it then waits for the expiry
// itself), and a running one keeps the row until it's done.
func (s *DomainEventsDispatchSuite) TestDispatchSchedulesOneExpiryJobPerSubject() {
	w := s.newWorker()
	a := uuid.New()
	at := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	s.writeExpiry(a, at.Add(time.Hour))
	s.writeExpiry(a, at)
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	args, scheduled := s.expiryJobs()
	s.Require().Len(args, 1, "one job for the subject, at the batch's earliest expiry")
	s.Equal(rules.EvaluateExpiryArgs{Source: effectors.SourceEvidence, SubjectID: a, At: at}, args[0])
	s.Equal(RulesQueue, s.jobs()[0].Queue)
	s.True(scheduled[0].Equal(at))
	s.Zero(s.unprocessed())

	// A later expiry is folded into the scheduled job.
	s.writeExpiry(a, at.Add(2*time.Hour))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	args, scheduled = s.expiryJobs()
	s.Require().Len(args, 1)
	s.True(scheduled[0].Equal(at))

	// An earlier one brings it forward: made available now.
	s.writeExpiry(a, at.Add(-30*time.Minute))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	args, scheduled = s.expiryJobs()
	s.Require().Len(args, 1)
	s.True(scheduled[0].Before(at.Add(-30*time.Minute)), "available now, scheduled at %s", scheduled[0])
	var state string
	s.Require().NoError(s.DB.Raw(`SELECT state FROM river_job WHERE kind = ?`, rules.JobKindEvaluateExpiry).Scan(&state).Error)
	s.Equal("available", state)
	s.Zero(s.unprocessed())

	// Running: the row waits for the next dispatch.
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'running', attempt = 1, attempted_at = now() WHERE kind = ?`, rules.JobKindEvaluateExpiry).Error)
	s.writeExpiry(a, at)
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Equal(int64(1), s.unprocessed())
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'completed', finalized_at = now() WHERE kind = ?`, rules.JobKindEvaluateExpiry).Error)
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Zero(s.unprocessed())
	args, _ = s.expiryJobs()
	s.Len(args, 2, "a new job once the last one completed")
}

// A change to a subject whose evaluation is running stays in the outbox until it can be
// enqueued (the running evaluation may have read the subject before it); one that's queued
// is folded into the queued job.
func (s *DomainEventsDispatchSuite) TestDispatchKeepsChangesOfARunningEvaluation() {
	w := s.newWorker()
	s.Require().NoError(s.DB.Create(&effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: "true", Enabled: true}).Error)
	a := uuid.New()
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Require().Len(s.evaluateJobs(), 1)

	// Queued: a second change is folded into it.
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 1)
	s.Zero(s.unprocessed())

	// Running: the change waits.
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'running', attempt = 1, attempted_at = now()`).Error)
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(outbox.SubjectChanged(s.DB, effectors.SourceEvidence, a))
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 1)
	s.Equal(int64(1), s.unprocessed(), "only the newest row of the subject is kept")

	// Done: the next dispatch enqueues it.
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'completed', finalized_at = now()`).Error)
	s.Require().NoError(w.Work(context.Background(), &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.evaluateJobs(), 2)
	s.Zero(s.unprocessed())
}

func (s *DomainEventsDispatchSuite) TestActiveBackfillRules() {
	workers := river.NewWorkers()
	river.AddWorker(workers, &RulesBackfillWorker{})
	_, client := newTestRiver(s.T(), s.DB, workers)
	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)
	running, done := uuid.New(), uuid.New()
	_, err := client.Insert(context.Background(), rules.BackfillArgs{RuleID: running}, &river.InsertOpts{Queue: RulesQueue})
	s.Require().NoError(err)
	res, err := client.Insert(context.Background(), rules.BackfillArgs{RuleID: done}, &river.InsertOpts{Queue: RulesQueue})
	s.Require().NoError(err)
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'completed', finalized_at = now() WHERE id = ?`, res.Job.ID).Error)

	active, err := activeBackfillRules(context.Background(), s.DB)
	s.Require().NoError(err)
	s.Equal(map[uuid.UUID]struct{}{running: {}}, active)
}

// The scheduler enqueues one tick per (effect, time), one delivery per (effect, generation)
// and at most one verification per agent per minute.
func (s *DomainEventsDispatchSuite) TestScheduler() {
	ctx := context.Background()
	workers := river.NewWorkers()
	river.AddWorker(workers, &RulesBackfillWorker{})
	river.AddWorker(workers, &EffectsTickWorker{})
	river.AddWorker(workers, &EffectsDeliverWorker{})
	river.AddWorker(workers, &EffectorVerifyWorker{})
	_, client := newTestRiver(s.T(), s.DB, workers)
	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)

	var unset riverEffectScheduler
	s.Error(unset.EnqueueTick(ctx, uuid.New(), time.Now()), "no client yet")

	sched := &riverEffectScheduler{client: client}
	effectID, agentID, ruleID := uuid.New(), uuid.New(), uuid.New()
	at := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	for range 2 {
		s.Require().NoError(sched.EnqueueTick(ctx, effectID, at))
		s.Require().NoError(sched.EnqueueDeliver(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 2}))
		s.Require().NoError(sched.EnqueueEffectorVerify(ctx, agentID))
	}
	s.Require().NoError(sched.EnqueueDeliver(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 3}))
	s.Require().NoError(sched.EnqueueBackfill(ctx, ruleID, nil, 0))

	jobs := s.jobs()
	kinds := map[string]int{}
	for _, j := range jobs {
		kinds[j.Kind]++
		switch j.Kind {
		case effects.JobKindTick:
			s.Equal(EffectsQueue, j.Queue)
			s.True(j.ScheduledAt.Equal(at))
		case rules.JobKindBackfill:
			s.Equal(RulesBackfillQueue, j.Queue)
		default:
			s.Equal(EffectsQueue, j.Queue)
		}
	}
	s.Equal(map[string]int{effects.JobKindTick: 1, effects.JobKindDeliver: 2, effector.JobKindVerify: 1, rules.JobKindBackfill: 1}, kinds)

	// River keeps a completed job, and a delivery with the same args is that job: a re-send of
	// generation 2 after its delivery ended needs its own resend to run. The same re-send
	// enqueued twice (after commit and by the dispatcher) is one job.
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'completed', finalized_at = now() WHERE kind = ?`, effects.JobKindDeliver).Error)
	s.Require().NoError(sched.EnqueueDeliver(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 2}))
	s.Equal(2, s.countJobs(effects.JobKindDeliver), "the completed job swallows the same args")
	for range 2 {
		s.Require().NoError(sched.EnqueueDeliver(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 2, Resend: 1764500000000000000}))
	}
	s.Equal(3, s.countJobs(effects.JobKindDeliver), "a re-send is a new job, once")
}

func (s *DomainEventsDispatchSuite) countJobs(kind string) int {
	n := 0
	for _, j := range s.jobs() {
		if j.Kind == kind {
			n++
		}
	}
	return n
}

// The workers run the engine: an evaluation activates an effect, its delivery reaches the
// agent, the prune and sweep run, and the verify worker verifies the agent's URL.
func (s *DomainEventsDispatchSuite) TestWorkersRunTheEngine() {
	ctx := context.Background()
	logger := zap.NewNop().Sugar()
	received := make(chan types.EffectorWebhook, 4)
	var failing atomic.Bool
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var hook types.EffectorWebhook
		_ = json.NewDecoder(r.Body).Decode(&hook)
		received <- hook
		if hook.Type == types.EffectorEventVerify {
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": hook.Challenge})
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer agentSrv.Close()

	agent, err := s.CreateAgent("platform-notify")
	s.Require().NoError(err)
	s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *agent.ID, BaseURL: agentSrv.URL, Status: effectors.AgentEffectorPendingVerify}).Error)
	target := "slack-user:UALICE"
	rule := effectors.Rule{Name: "r", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState, WhenExpr: `subject.status == "not-satisfied"`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *agent.ID, EffectorAction: "notify-owner", TargetIdentity: &target}}}
	s.Require().NoError(s.DB.Create(&rule).Error)
	stream := uuid.New()
	s.Require().NoError(s.DB.Create(&relational.Evidence{UUID: stream, Title: "t", Start: time.Now(), End: time.Now(),
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"})}).Error)

	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	engine := effects.NewEngine(s.DB, env, nil, time.Hour, logger)
	deliverer := newTestDeliverer(s.T(), s.DB, "")

	s.Require().NoError((&RulesEvaluateSubjectWorker{engine: engine}).Work(ctx, &river.Job[rules.EvaluateSubjectArgs]{Args: rules.EvaluateSubjectArgs{Source: effectors.SourceEvidence, SubjectID: stream}}))
	var effect effectors.Effect
	s.Require().NoError(s.DB.First(&effect, "target_identity = ?", target).Error)
	s.Equal(effectors.EffectStateActive, effect.State)
	s.Require().NoError((&RulesBackfillWorker{engine: engine}).Work(ctx, &river.Job[rules.BackfillArgs]{Args: rules.BackfillArgs{RuleID: rule.ID}}))
	s.Require().NoError((&EffectsTickWorker{engine: engine}).Work(ctx, &river.Job[effects.TickArgs]{Args: effects.TickArgs{EffectID: effect.ID, At: time.Now().Add(-time.Second)}}))

	// Not verified yet: the delivery snoozes; the verify worker makes the agent ready.
	deliver := &EffectsDeliverWorker{deliverer: deliverer}
	job := &river.Job[effects.DeliverArgs]{JobRow: &rivertype.JobRow{Attempt: 1, MaxAttempts: 5, CreatedAt: time.Now()}, Args: effects.DeliverArgs{EffectID: effect.ID, Generation: 1}}
	var snooze *river.JobSnoozeError
	s.ErrorAs(deliver.Work(ctx, job), &snooze)
	s.Require().NoError((&EffectorVerifyWorker{deliverer: deliverer}).Work(ctx, &river.Job[effector.VerifyArgs]{Args: effector.VerifyArgs{AgentID: *agent.ID}}))
	s.Equal(types.EffectorEventVerify, (<-received).Type)
	s.Require().NoError(deliver.Work(ctx, job))
	hook := <-received
	s.Equal(types.EffectEventApply, hook.Type)
	s.Equal(effect.ID.String(), hook.Effect.ID)

	// A server error is retried.
	failing.Store(true)
	s.Error(deliver.Work(ctx, job))
	s.WithinDuration(time.Now().Add(2*time.Second), deliver.NextRetry(job), time.Second)

	s.Require().NoError(NewEffectsPruneWorker(s.DB, logger).Work(ctx, &river.Job[EffectsPruneArgs]{}))
	sweep := &RulesSweepWorker{engine: engine, db: s.DB, logger: logger}
	s.Require().NoError(sweep.Work(ctx, &river.Job[RulesSweepArgs]{}), "no rule reads now: nothing to sweep")
}

// A backfill's outbox row enqueued after commit (Flush) and claimed by the dispatcher before
// it was marked processed is one rules.backfill job, not two full backfills.
func (s *DomainEventsDispatchSuite) TestBackfillIsOneJobPerOutboxRow() {
	ctx := context.Background()
	w := s.newWorker()
	client, ok := w.inserter.(*river.Client[pgx.Tx])
	s.Require().True(ok)
	ruleID := uuid.New()
	out := &effects.Outcome{Backfills: []effects.BackfillRequest{{RuleID: ruleID}}}
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error { return out.Persist(tx, time.Now()) }))
	// Enqueued after commit, not marked processed yet (no db): the dispatcher claims the row.
	s.Require().NoError(out.Flush(ctx, nil, &riverEffectScheduler{client: client}))
	s.Equal(int64(1), s.unprocessed())
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))

	jobs := s.jobs()
	s.Require().Len(jobs, 1, "one backfill for one outbox row")
	s.Equal(rules.JobKindBackfill, jobs[0].Kind)
	var args rules.BackfillArgs
	s.Require().NoError(json.Unmarshal(jobs[0].Args, &args))
	s.Equal(ruleID, args.RuleID)
	s.NotZero(args.EventID)
	s.Zero(s.unprocessed())

	// Another row for the same rule is another backfill.
	s.Require().NoError(s.DB.Transaction(func(tx *gorm.DB) error {
		return (&effects.Outcome{Backfills: []effects.BackfillRequest{{RuleID: ruleID}}}).Persist(tx, time.Now())
	}))
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	s.Len(s.jobs(), 2)
}
