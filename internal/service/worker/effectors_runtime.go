package worker

import (
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/robfig/cron/v3"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// domainEventsDispatchInterval is how often the outbox is dispatched.
const domainEventsDispatchInterval = 2 * time.Second

// rulesSweepInterval is how often rules whose `when` references now are re-evaluated.
const rulesSweepInterval = time.Minute

// effectorsEnabled reports whether the rule engine runs: effectors are on (a signing key).
func effectorsEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Effector.Enabled()
}

// newEffectsEngine builds the effect engine from config.
func newEffectsEngine(db *gorm.DB, cfg *config.Config, scheduler effects.Scheduler, logger *zap.SugaredLogger) (*effects.Engine, error) {
	env, err := rules.NewEvidenceEnv(cfg.Effector.CostLimit())
	if err != nil {
		return nil, err
	}
	staleAfter := config.DefaultAgentsConfig().InstanceStaleAfter
	if cfg.Agents != nil && cfg.Agents.InstanceStaleAfter > 0 {
		staleAfter = cfg.Agents.InstanceStaleAfter
	}
	return effects.NewEngine(db, env, scheduler, staleAfter, logger), nil
}

// effectorPeriodicJobs dispatches the outbox every 2s, prunes effector data (and processed
// outbox rows) hourly and sweeps now-dependent rules every minute.
func effectorPeriodicJobs() []*river.PeriodicJob {
	hourly, _ := cron.ParseStandard("@hourly")
	return []*river.PeriodicJob{
		river.NewPeriodicJob(
			river.PeriodicInterval(domainEventsDispatchInterval),
			func() (river.JobArgs, *river.InsertOpts) {
				return DomainEventsDispatchArgs{}, &river.InsertOpts{Queue: RulesQueue, MaxAttempts: 1}
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		),
		river.NewPeriodicJob(
			hourly,
			func() (river.JobArgs, *river.InsertOpts) {
				return EffectsPruneArgs{}, &river.InsertOpts{
					Queue: "scheduler", MaxAttempts: 3,
					UniqueOpts: river.UniqueOpts{ByArgs: true, ByPeriod: 30 * time.Minute},
				}
			},
			&river.PeriodicJobOpts{RunOnStart: true},
		),
		river.NewPeriodicJob(
			river.PeriodicInterval(rulesSweepInterval),
			func() (river.JobArgs, *river.InsertOpts) {
				return RulesSweepArgs{}, &river.InsertOpts{Queue: RulesSweepQueue, MaxAttempts: 1,
					UniqueOpts: river.UniqueOpts{ByArgs: true, ByPeriod: rulesSweepInterval}}
			},
			&river.PeriodicJobOpts{RunOnStart: false},
		),
	}
}

// addEffectorQueues adds the rule engine's queues to a River config. The now sweep has its
// own single-worker queue, so a long sweep doesn't hold up evaluations of changed subjects.
func addEffectorQueues(riverConfig *river.Config) {
	if riverConfig.Queues == nil {
		riverConfig.Queues = map[string]river.QueueConfig{}
	}
	riverConfig.Queues[RulesQueue] = river.QueueConfig{MaxWorkers: 5}
	riverConfig.Queues[EffectsQueue] = river.QueueConfig{MaxWorkers: 10}
	riverConfig.Queues[RulesSweepQueue] = river.QueueConfig{MaxWorkers: 1}
}

// effectorRuntime is the effector rule engine as the worker service runs it: its engine,
// its periodic jobs, and the scheduler its jobs are enqueued with once the River client
// exists.
type effectorRuntime struct {
	engine    *effects.Engine
	periodic  []*river.PeriodicJob
	scheduler *riverEffectScheduler
}

// newEffectorRuntime registers the rule engine's workers on workers, with storable errors
// (storable). signer nil loads CCF_EFFECTOR_SIGNING_KEY. Set scheduler.client once the River
// client exists.
func newEffectorRuntime(workers *river.Workers, db *gorm.DB, pool *pgxpool.Pool, cfg *config.Config, signer *effector.Signer, logger *zap.SugaredLogger) (*effectorRuntime, error) {
	scheduler := &riverEffectScheduler{}
	engine, err := newEffectsEngine(db, cfg, scheduler, logger)
	if err != nil {
		return nil, fmt.Errorf("effects engine: %w", err)
	}
	if signer == nil {
		if signer, err = effector.LoadSigner(cfg.Effector); err != nil {
			return nil, fmt.Errorf("effect deliveries: %w", err)
		}
	}
	deliverer := effector.NewDeliverer(db, effector.NewClient(signer, cfg.Effector.DeliveryTimeout), cfg.WebBaseURL, logger)
	addEffectorWorker(workers, NewDomainEventsDispatchWorker(pool, logger))
	addEffectorWorker(workers, NewEffectsPruneWorker(db, logger))
	addEffectorWorker(workers, &RulesSweepWorker{engine: engine, db: db, logger: logger})
	addEffectorWorker(workers, &RulesEvaluateSubjectWorker{engine: engine})
	addEffectorWorker(workers, &RulesEvaluateExpiryWorker{engine: engine})
	addEffectorWorker(workers, &RulesBackfillWorker{engine: engine})
	addEffectorWorker(workers, &RulesComponentsChangedWorker{engine: engine, logger: logger})
	addEffectorWorker(workers, &EffectsTickWorker{engine: engine})
	addEffectorWorker(workers, &EffectsDeliverWorker{deliverer: deliverer})
	addEffectorWorker(workers, &EffectorVerifyWorker{deliverer: deliverer})
	return &effectorRuntime{engine: engine, periodic: effectorPeriodicJobs(), scheduler: scheduler}, nil
}

// EffectorJobs enqueues effector verification and redeliveries for the API's effector routes,
// or nil when the rule engine doesn't run (effectors off or the worker service disabled).
func (s *Service) EffectorJobs() effector.Jobs {
	if s == nil || s.effectorRT == nil {
		return nil
	}
	return s.effectorRT.scheduler
}

// EffectsEngine is the rule lifecycle the rule routes apply changes through, or nil when the
// rule engine doesn't run (effectors off or the worker service disabled).
func (s *Service) EffectsEngine() rules.Lifecycle {
	if s == nil || s.effectorRT == nil {
		return nil
	}
	return s.effectorRT.engine
}
