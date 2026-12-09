//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/outbox"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
)

func (s *DomainEventsDispatchSuite) writeDelivery(effectID uuid.UUID, generation int64, update bool) {
	_, err := outbox.WriteJob(s.DB, effectors.DomainEventEffectDeliver, effectID, effects.DeliverPayload{Generation: generation, Update: update}, time.Now())
	s.Require().NoError(err)
}

// With an update debounce, the dispatcher turns an effect's updated generations into one
// effects.deliver-latest at the end of the window, which later updates join while it waits;
// one that arrives while it runs waits in the outbox, as a running evaluation's change does.
// Other transitions, and updates without a debounce, are delivered at once.
func (s *DomainEventsDispatchSuite) TestDispatchCoalescesUpdatedDeliveries() {
	ctx := context.Background()
	w := s.newWorker()
	w.updateDebounce = 2 * time.Second
	effectID := uuid.New()
	before := time.Now()
	for g := int64(2); g <= 4; g++ {
		s.writeDelivery(effectID, g, true)
	}
	s.writeDelivery(effectID, 5, false)
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	jobs := s.jobs()
	s.Require().Len(jobs, 2)
	s.Equal(effects.JobKindDeliverLatest, jobs[0].Kind)
	s.Equal(EffectsQueue, jobs[0].Queue)
	var latest effects.DeliverLatestArgs
	s.Require().NoError(json.Unmarshal(jobs[0].Args, &latest))
	s.Equal(effects.DeliverLatestArgs{EffectID: effectID}, latest)
	s.False(jobs[0].ScheduledAt.Before(before.Add(2*time.Second).Truncate(time.Microsecond)), "at the end of the window")
	var deliver effects.DeliverArgs
	s.Require().NoError(json.Unmarshal(jobs[1].Args, &deliver))
	s.Equal(effects.DeliverArgs{EffectID: effectID, Generation: 5}, deliver, "not an update: at once")
	s.Zero(s.unprocessed())

	// Waiting: another update joins it.
	s.writeDelivery(effectID, 6, true)
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	s.Equal(1, s.countJobs(effects.JobKindDeliverLatest))
	s.Zero(s.unprocessed())

	// Running: it may have read the effect before this update, so the update waits.
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'running', attempt = 1, attempted_at = now() WHERE kind = ?`, effects.JobKindDeliverLatest).Error)
	s.writeDelivery(effectID, 7, true)
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	s.Equal(1, s.countJobs(effects.JobKindDeliverLatest))
	s.Equal(int64(1), s.unprocessed())
	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'completed', finalized_at = now() WHERE kind = ?`, effects.JobKindDeliverLatest).Error)
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	s.Equal(2, s.countJobs(effects.JobKindDeliverLatest), "a new window once it's done")
	s.Zero(s.unprocessed())

	// No debounce: every update is delivered at once.
	w.updateDebounce = 0
	s.writeDelivery(effectID, 8, true)
	s.Require().NoError(w.Work(ctx, &river.Job[DomainEventsDispatchArgs]{}))
	s.Equal(2, s.countJobs(effects.JobKindDeliver))
}

// The scheduler coalesces updates the same way after commit; ErrEnqueueLater leaves the
// outbox row for the dispatcher when the effect's coalesced delivery is running.
func (s *DomainEventsDispatchSuite) TestSchedulerCoalescesUpdates() {
	ctx := context.Background()
	workers := river.NewWorkers()
	river.AddWorker(workers, &EffectsDeliverWorker{})
	river.AddWorker(workers, &EffectsDeliverLatestWorker{})
	_, client := newTestRiver(s.T(), s.DB, workers)
	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)

	sched := &riverEffectScheduler{client: client, updateDebounce: time.Minute}
	effectID := uuid.New()
	s.Require().NoError(sched.EnqueueUpdate(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 2}))
	s.Require().NoError(sched.EnqueueUpdate(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 3}))
	jobs := s.jobs()
	s.Require().Len(jobs, 1)
	s.Equal(effects.JobKindDeliverLatest, jobs[0].Kind)
	s.WithinDuration(time.Now().Add(time.Minute), jobs[0].ScheduledAt, 10*time.Second)

	s.Require().NoError(s.DB.Exec(`UPDATE river_job SET state = 'running', attempt = 1, attempted_at = now()`).Error)
	s.ErrorIs(sched.EnqueueUpdate(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 4}), effects.ErrEnqueueLater)

	now := &riverEffectScheduler{client: client}
	s.Require().NoError(now.EnqueueUpdate(ctx, effects.DeliverArgs{EffectID: effectID, Generation: 4}))
	s.Equal(1, s.countJobs(effects.JobKindDeliver), "no debounce: delivered at once")
}

// effects.deliver-latest delivers the effect's latest generation when it's an updated one,
// once; any other latest generation has its own delivery.
func (s *DomainEventsDispatchSuite) TestDeliverLatestDeliversTheLatestUpdate() {
	ctx := context.Background()
	workers := river.NewWorkers()
	river.AddWorker(workers, &EffectsDeliverWorker{})
	_, client := newTestRiver(s.T(), s.DB, workers)
	s.Require().NoError(s.DB.Exec(`DELETE FROM river_job`).Error)
	w := &EffectsDeliverLatestWorker{db: s.DB, scheduler: &riverEffectScheduler{client: client}}
	work := func(id uuid.UUID) {
		s.Require().NoError(w.Work(ctx, &river.Job[effects.DeliverLatestArgs]{Args: effects.DeliverLatestArgs{EffectID: id}}))
	}

	effect := effectors.Effect{
		ID: uuid.New(), RuleID: uuid.New(), RuleActionID: uuid.New(), AgentID: uuid.New(), EffectorAction: "notify-owner",
		TargetIdentity: "slack-user:UALICE", State: effectors.EffectStateActive, Generation: 4, Transition: effects.TransitionUpdated,
	}
	s.Require().NoError(s.DB.Create(&effect).Error)
	work(effect.ID)
	work(effect.ID)
	jobs := s.jobs()
	s.Require().Len(jobs, 1, "one delivery per generation")
	var deliver effects.DeliverArgs
	s.Require().NoError(json.Unmarshal(jobs[0].Args, &deliver))
	s.Equal(effects.DeliverArgs{EffectID: effect.ID, Generation: 4}, deliver)

	s.Require().NoError(s.DB.Model(&effect).Updates(map[string]any{"generation": 5, "transition": effects.TransitionCleared, "state": effectors.EffectStateInactive}).Error)
	work(effect.ID)
	s.Len(s.jobs(), 1, "a cleared generation has its own delivery")
	work(uuid.New())
	s.Len(s.jobs(), 1, "a deleted effect: nothing")
}
