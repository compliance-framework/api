package worker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/email"
	"github.com/compliance-framework/api/internal/service/llm"
	"github.com/compliance-framework/api/internal/service/notification"
	emailprovider "github.com/compliance-framework/api/internal/service/notification/providers/email"
	slackprovider "github.com/compliance-framework/api/internal/service/notification/providers/slack"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	riskrel "github.com/compliance-framework/api/internal/service/relational/risks"
	"github.com/compliance-framework/api/internal/service/relational/workflows"
	slacksvc "github.com/compliance-framework/api/internal/service/slack"
	"github.com/compliance-framework/api/internal/workflow"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"
	"github.com/robfig/cron/v3"
	"github.com/slack-go/slack"
	"go.uber.org/zap"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Service manages the River client and workers
type Service struct {
	client     *river.Client[pgx.Tx]
	config     *config.WorkerConfig
	db         *gorm.DB
	emailSvc   *email.Service
	digestSvc  DigestService
	slackSvc   SlackService
	userRepo   UserRepository
	logger     *zap.SugaredLogger
	started    bool
	startedMu  sync.RWMutex
	pgxPool    *pgxpool.Pool
	digestCfg  *config.Config
	aiEnabled  bool
	webBaseURL string

	// Workflow services
	workflowExecutor *workflow.DAGExecutor

	// evidenceBatchWorker processes evidence batch chunks once the API registers its
	// processor (SetEvidenceBatchProcessor). Nil when the worker service is disabled.
	evidenceBatchWorker *EvidenceBatchWorker

	// effectorRT is the effector rule engine. Nil unless effectors are on.
	effectorRT *effectorRuntime
}

type riverClientProxy struct {
	client *river.Client[pgx.Tx]
}

func (p *riverClientProxy) InsertMany(ctx context.Context, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error) {
	if p.client == nil {
		return nil, fmt.Errorf("river client not initialized")
	}
	return p.client.InsertMany(ctx, params)
}

type notificationEnqueuerProxy struct {
	enqueuer workflow.NotificationEnqueuer
}

func (p *notificationEnqueuerProxy) EnqueueWorkflowTaskAssigned(ctx context.Context, stepExecution *workflows.StepExecution) error {
	if p.enqueuer == nil {
		return fmt.Errorf("notification enqueuer not initialized")
	}
	return p.enqueuer.EnqueueWorkflowTaskAssigned(ctx, stepExecution)
}

func (p *notificationEnqueuerProxy) EnqueueWorkflowExecutionFailed(ctx context.Context, execution *workflows.WorkflowExecution) error {
	if p.enqueuer == nil {
		return fmt.Errorf("notification enqueuer not initialized")
	}
	return p.enqueuer.EnqueueWorkflowExecutionFailed(ctx, execution)
}

// NewServiceWithDigest creates a new worker service with digest support.
// profileResolver is injected to resolve profile control keys for the orphaned risk cleanup worker;
// it must implement ProfileControlResolver and is typically a closure over oscal handler functions.
func NewServiceWithDigest(
	cfg *config.WorkerConfig,
	db *gorm.DB,
	emailSvc *email.Service,
	digestSvc DigestService,
	digestCfg *config.Config,
	profileResolver ProfileControlResolver,
	logger *zap.SugaredLogger,
) (*Service, error) {
	if !cfg.Enabled {
		logger.Info("Worker service is disabled")
		return &Service{
			config:    cfg,
			db:        db,
			emailSvc:  emailSvc,
			digestSvc: digestSvc,
			digestCfg: digestCfg,
			aiEnabled: false,
			logger:    logger,
			started:   false,
		}, nil
	}

	if emailSvc == nil {
		return nil, fmt.Errorf("email service is required for worker service")
	}
	if profileResolver == nil {
		return nil, fmt.Errorf("profile control resolver is required for worker service")
	}

	// Get pgx pool from GORM
	// Note: Creating a separate pgx pool for River workers is acceptable here because:
	// 1. River requires a pgxpool.Pool specifically, not GORM's generic interface
	// 2. We use conservative pool settings to avoid exhaustion
	// 3. The pools share the same database but operate independently
	var pgxPool *pgxpool.Pool
	// Since GORM's ConnPool doesn't directly expose pgxpool.Pool,
	// we need to create a new pool from the DSN
	dialector, ok := db.Dialector.(*postgres.Dialector)
	if !ok {
		return nil, fmt.Errorf("worker service requires a postgres dialector, got %T", db.Dialector)
	}
	dsn := dialector.DSN

	// Configure pgx pool with conservative settings to avoid connection exhaustion
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to parse pgx pool config: %w", err)
	}
	// Limit connections to avoid exhausting database connections
	// Use a small fraction of typical connection limits
	poolConfig.MaxConns = 10 // Conservative limit for worker pool
	poolConfig.MinConns = 2  // Keep minimum connections warm

	pool, err := pgxpool.NewWithConfig(context.Background(), poolConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create pgx pool: %w", err)
	}
	pgxPool = pool

	// Create workflow services
	stepExecService := workflows.NewStepExecutionService(db, nil)
	workflowExecService := workflows.NewWorkflowExecutionService(db)
	stepDefService := workflows.NewWorkflowStepDefinitionService(db)
	workflowInstService := workflows.NewWorkflowInstanceService(db)
	roleAssignmentService := workflows.NewRoleAssignmentService(db)

	// Create proxies to handle circular dependency (Service implements NotificationEnqueuer but is built after workflow objects)
	clientProxy := &riverClientProxy{}
	enqueuerProxy := &notificationEnqueuerProxy{}

	// Create assignment service
	assignmentService := workflow.NewAssignmentService(roleAssignmentService, stepExecService, db, logger, enqueuerProxy)

	// Create workflow executor
	workflowLogger := log.New(os.Stdout, "[WORKFLOW] ", log.LstdFlags)
	executor := workflow.NewDAGExecutor(
		stepExecService,
		workflowExecService,
		stepDefService,
		assignmentService,
		workflowLogger,
		enqueuerProxy,
	)

	// Determine grace period days for workflow expiry and scheduling, with safe defaults.
	gracePeriodDays := config.DefaultWorkflowConfig().GracePeriodDays
	overdueCheckEnabled := config.DefaultWorkflowConfig().OverdueCheckEnabled
	if digestCfg != nil && digestCfg.Workflow != nil {
		gracePeriodDays = digestCfg.Workflow.GracePeriodDays
		overdueCheckEnabled = digestCfg.Workflow.OverdueCheckEnabled
	}

	// Initialize evidence integration and set it on the executor
	// Workflow evidence feeds the effector rule engine like ingested evidence (see below).
	evidenceIntegration := workflow.NewEvidenceIntegration(db, logger, gracePeriodDays).WithDomainEvents(digestCfg.EffectorDomainEvents())
	executor.SetEvidenceIntegration(evidenceIntegration)

	// Set evidence integration on step execution service
	stepExecService.SetEvidenceCreator(evidenceIntegration)

	// Set evidence integration on workflow execution service
	workflowExecService.SetEvidenceCreator(evidenceIntegration)

	// Create workflow workers
	workflowExecutionWorker := workflow.NewWorkflowExecutionWorker(executor, evidenceIntegration, logger)

	// Create Manager with proxy
	workflowManager := workflow.NewManager(
		clientProxy,
		workflowExecService,
		workflowInstService,
		stepExecService,
		logger,
		enqueuerProxy,
	)
	workflowManager.SetEvidenceCreator(evidenceIntegration)

	overdueService := workflow.NewOverdueService(
		db,
		workflowExecService,
		stepExecService,
		evidenceIntegration,
		logger,
		gracePeriodDays,
		enqueuerProxy,
	)

	schedulerWorker := workflow.NewWorkflowSchedulerWorker(
		workflowManager,
		workflowInstService,
		overdueService,
		overdueCheckEnabled,
		logger,
		gracePeriodDays,
	)

	// Register workers with dependencies injected
	// We start with the email/digest workers
	userRepo := NewGORMUserRepository(db)
	webBaseURL := ""
	if digestCfg != nil {
		webBaseURL = digestCfg.WebBaseURL
	}
	maxAttempts := cfg.RetryPolicy.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = 5
	}

	var slackService SlackService
	if digestCfg != nil {
		svc, slackErr := slacksvc.NewService(digestCfg.Slack, logger)
		if slackErr != nil {
			return nil, fmt.Errorf("failed to create slack service: %w", slackErr)
		}
		slackService = svc
	}
	notificationWorkerEnqueuer := newWorkerNotificationEnqueuer(clientProxy, cfg.Queue, maxAttempts)
	workers := Workers(emailSvc, digestSvc, slackService, userRepo, db, webBaseURL, notificationWorkerEnqueuer, logger)

	dueSoonRuntimeProvider := newWorkerNotificationRuntimeProvider(
		emailSvc,
		slackService,
		func() notification.WorkerEnqueuer { return notificationWorkerEnqueuer },
	)

	// Add workflow workers
	river.AddWorker(workers, river.WorkFunc(workflowExecutionWorker.Work))
	river.AddWorker(workers, river.WorkFunc(schedulerWorker.Work))

	// Add due-soon checker worker (uses clientProxy which is wired to the real client after construction)
	dueSoonCheckerWorker := NewDueSoonCheckerWorker(
		db,
		webBaseURL,
		dueSoonRuntimeProvider,
		logger,
	)
	river.AddWorker(workers, river.WorkFunc(dueSoonCheckerWorker.Work))

	// Add workflow task digest checker worker
	digestCheckerWorker := NewWorkflowTaskDigestCheckerWorker(db, clientProxy, logger)
	river.AddWorker(workers, river.WorkFunc(digestCheckerWorker.Work))

	// Add risk scanner workers
	riskCfg := config.DefaultRiskConfig()
	if digestCfg != nil && digestCfg.Risk != nil {
		riskCfg = digestCfg.Risk
	}

	riskReminderScannerWorker := NewRiskReviewDeadlineReminderScannerWorker(db, clientProxy, logger)
	river.AddWorker(workers, river.WorkFunc(riskReminderScannerWorker.Work))

	riskOverdueScannerWorker := NewRiskReviewOverdueEscalationScannerWorker(
		db,
		clientProxy,
		logger,
		riskCfg.AutoReopenEnabled,
		riskCfg.AutoReopenThresholdDays,
	)
	river.AddWorker(workers, river.WorkFunc(riskOverdueScannerWorker.Work))

	riskStaleScannerWorker := NewRiskStaleRiskScannerWorker(db, clientProxy, logger)
	river.AddWorker(workers, river.WorkFunc(riskStaleScannerWorker.Work))

	riskReconciliationScannerWorker := NewRiskEvidenceReconciliationScannerWorker(db, clientProxy, logger)
	river.AddWorker(workers, river.WorkFunc(riskReconciliationScannerWorker.Work))

	riskOpenDigestSchedulerWorker := NewRiskOpenDigestSchedulerWorker(db, clientProxy, riskCfg.OpenDigestWindow, logger)
	river.AddWorker(workers, river.WorkFunc(riskOpenDigestSchedulerWorker.Work))

	// Add orphaned risk cleanup worker — triggered on-demand when SSP profile binding changes
	riskOrphanedCleanupWorker := NewRiskOrphanedCleanupWorker(db, riskrel.NewRiskService(db), profileResolver, logger)
	river.AddWorker(workers, river.WorkFunc(riskOrphanedCleanupWorker.Work))

	// Add POAM scanner workers (BCH-1186 Phase 3)
	poamCfg := config.DefaultPoamConfig()
	if digestCfg != nil && digestCfg.Poam != nil {
		poamCfg = digestCfg.Poam
	}
	poamReminderWindow := time.Duration(poamCfg.ReminderWindowDays) * 24 * time.Hour
	poamDeadlineScannerWorker := NewPoamDeadlineReminderScannerWorker(db, clientProxy, userRepo, webBaseURL, poamReminderWindow, logger)
	river.AddWorker(workers, river.WorkFunc(poamDeadlineScannerWorker.Work))

	poamOverdueTransitionScannerWorker := NewPoamOverdueTransitionScannerWorker(db, clientProxy, userRepo, webBaseURL, logger)
	river.AddWorker(workers, river.WorkFunc(poamOverdueTransitionScannerWorker.Work))

	milestoneOverdueScannerWorker := NewMilestoneOverdueScannerWorker(db, clientProxy, userRepo, webBaseURL, logger)
	river.AddWorker(workers, river.WorkFunc(milestoneOverdueScannerWorker.Work))

	// POAM digest scheduler worker (BCH-1186 Phase 4)
	poamOpenDigestSchedulerWorker := NewPoamOpenDigestSchedulerWorker(db, clientProxy, poamCfg.OpenDigestWindow, logger)
	river.AddWorker(workers, river.WorkFunc(poamOpenDigestSchedulerWorker.Work))

	// Agent instance pruning (R37)
	agentInstancePruneWorker := NewAgentInstancePruneWorker(db, agentcfg.SettingsFromConfig(digestCfg), logger)
	river.AddWorker(workers, river.WorkFunc(agentInstancePruneWorker.Work))

	aiEnabled := digestCfg != nil && digestCfg.AI != nil && digestCfg.AI.Enabled
	if aiEnabled {
		llmClient := llm.NewAnthropicClient(llm.AnthropicConfig{
			Enabled:        true,
			APIKey:         digestCfg.AI.APIKey,
			Model:          digestCfg.AI.Model,
			BaseURL:        digestCfg.AI.BaseURL,
			RequestTimeout: digestCfg.AI.RequestTimeout,
		})
		dashboardSuggestionWorker := NewDashboardSuggestionWorker(db, llmClient, digestCfg.AI, logger)
		river.AddWorker(workers, dashboardSuggestionWorker)
	}

	evidenceBatchWorker := NewEvidenceBatchWorker()
	river.AddWorker(workers, evidenceBatchWorker)
	evidenceBatchRetention, evidenceBatchPruneSchedule := evidenceBatchPruneSettings(digestCfg)
	evidenceBatchPruneWorker := NewEvidenceBatchPruneWorker(db, evidenceBatchRetention, logger)
	river.AddWorker(workers, river.WorkFunc(evidenceBatchPruneWorker.Work))
	sspScopeAutoFiltersWorker := NewSSPScopeAutoFiltersWorker(db, logger)
	river.AddWorker(workers, river.WorkFunc(sspScopeAutoFiltersWorker.Work))
	sspTemplateDiscoveryWorker := NewSSPTemplateDiscoveryWorker(db, profileResolver, logger)
	river.AddWorker(workers, river.WorkFunc(sspTemplateDiscoveryWorker.Work))

	// Configure periodic jobs. Evidence batches are always pruned: nothing else bounds
	// their tables.
	periodicJobs := periodicJobsFromConfig(digestCfg, logger)
	periodicJobs = append(periodicJobs, NewEvidenceBatchPrunePeriodicJob(evidenceBatchPruneSchedule, logger))
	periodicJobs = append(periodicJobs, NewSSPScopeAutoFiltersPeriodicJob(sspScopeAutoFiltersSchedule(digestCfg), logger))
	periodicJobs = append(periodicJobs, NewSSPTemplateDiscoveryPeriodicJob(sspTemplateDiscoverySchedule(digestCfg), logger))

	// The effector rule engine (docs/effectors): its workers, queues and periodic jobs, only
	// when effectors are on. Evidence writes then record domain events for it to dispatch.
	var effectorRT *effectorRuntime
	if effectorsEnabled(digestCfg) {
		if effectorRT, err = newEffectorRuntime(workers, db, pgxPool, digestCfg, nil, logger); err != nil {
			return nil, err
		}
		periodicJobs = append(periodicJobs, effectorRT.periodic...)
	}

	// Create River client with pgxv5 driver
	riverConfig := buildRiverConfig(cfg, workers, periodicJobs, aiConfigFromConfig(digestCfg), evidenceBatchConfigFromConfig(digestCfg))
	if effectorRT != nil {
		addEffectorQueues(&riverConfig, digestCfg.Effector)
	}

	// Create the client
	client, err := river.NewClient(riverpgxv5.New(pgxPool), &riverConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create River client: %w", err)
	}

	// Update proxy with actual client
	clientProxy.client = client
	if effectorRT != nil {
		effectorRT.scheduler.client = client
	}

	service := &Service{
		client:     client,
		config:     cfg,
		db:         db,
		emailSvc:   emailSvc,
		digestSvc:  digestSvc,
		slackSvc:   slackService,
		userRepo:   userRepo,
		digestCfg:  digestCfg,
		aiEnabled:  aiEnabled,
		webBaseURL: webBaseURL,
		logger:     logger,
		started:    false,
		pgxPool:    pgxPool,

		workflowExecutor:    executor,
		evidenceBatchWorker: evidenceBatchWorker,
		effectorRT:          effectorRT,
	}

	// Wire the service itself into the notification enqueuer proxy now that it is fully constructed.
	enqueuerProxy.enqueuer = service

	return service, nil
}

// GetDAGExecutor returns the shared DAG executor used by workflow River workers.
// Returns nil when the worker service is disabled.
func (s *Service) GetDAGExecutor() *workflow.DAGExecutor {
	return s.workflowExecutor
}

// Start starts the worker service
func (s *Service) Start(ctx context.Context) error {
	if !s.config.Enabled {
		s.logger.Info("Worker service is disabled, not starting")
		return nil
	}

	s.startedMu.Lock()
	defer s.startedMu.Unlock()

	if s.started {
		s.logger.Warn("Worker service is already started")
		return nil
	}

	s.logger.Infow("Starting worker service",
		"workers", s.config.Workers,
		"default_email_queue", s.emailQueue(),
		"slack_queue", s.slackQueue(),
		"use_polling", s.config.UsePolling,
	)

	// Start the workers with the provided context (no dependency injection needed)
	if err := s.client.Start(ctx); err != nil {
		return fmt.Errorf("failed to start River client: %w", err)
	}

	s.started = true
	s.logger.Info("Worker service started successfully")
	return nil
}

// Stop stops the worker service
func (s *Service) Stop(ctx context.Context) error {
	s.startedMu.Lock()
	defer s.startedMu.Unlock()

	if !s.config.Enabled || !s.started {
		s.logger.Info("Worker service is not running")
		return nil
	}

	s.logger.Info("Stopping worker service")

	// Stop the client with a graceful shutdown period
	stopCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	if err := s.client.Stop(stopCtx); err != nil {
		s.logger.Errorw("Failed to stop River client gracefully", "error", err)
		return fmt.Errorf("failed to stop River client: %w", err)
	}

	// Close pgx pool
	if s.pgxPool != nil {
		s.pgxPool.Close()
	}

	s.started = false
	s.logger.Info("Worker service stopped")
	return nil
}

// IsStarted returns true if the worker service is started
func (s *Service) IsStarted() bool {
	s.startedMu.RLock()
	defer s.startedMu.RUnlock()
	return s.started
}

// GetClient returns the River client for job insertion
func (s *Service) GetClient() *river.Client[pgx.Tx] {
	return s.client
}

// Migrate runs River migrations
func (s *Service) Migrate(ctx context.Context) error {
	if !s.config.Enabled {
		s.logger.Info("Worker service is disabled, skipping migration")
		return nil
	}

	if s.pgxPool == nil {
		return fmt.Errorf("pgx pool is not initialized - worker service may be disabled")
	}

	// Get migrator from the driver
	migrator, err := rivermigrate.New(riverpgxv5.New(s.pgxPool), &rivermigrate.Config{})
	if err != nil {
		return fmt.Errorf("failed to create migrator: %w", err)
	}

	_, err = migrator.Migrate(ctx, rivermigrate.DirectionUp, &rivermigrate.MigrateOpts{})
	if err != nil {
		return fmt.Errorf("failed to run River migrations: %w", err)
	}

	s.logger.Info("River migrations completed successfully")
	return nil
}

// NewDigestPeriodicJob creates a periodic job for digest scheduling
func NewDigestPeriodicJob(cronSchedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	schedule := parseCronScheduleWithFallback(cronSchedule, "@weekly", "digest", logger)

	return river.NewPeriodicJob(
		schedule,
		func() (river.JobArgs, *river.InsertOpts) {
			return &SendGlobalDigestArgs{}, &river.InsertOpts{
				Queue:       "digest",
				MaxAttempts: 3,
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false, // Don't run immediately on startup
		},
	)
}

func NewWorkflowSchedulerPeriodicJob(cronSchedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	schedule := parseCronScheduleWithFallback(cronSchedule, "@every 15m", "workflow scheduler", logger)

	return river.NewPeriodicJob(
		schedule,
		workflowSchedulerPeriodicJobConstructor,
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func workflowSchedulerPeriodicJobConstructor() (river.JobArgs, *river.InsertOpts) {
	return &workflow.ScheduleWorkflowsArgs{}, workflow.JobInsertOptionsForScheduler()
}

func parseCronScheduleWithFallback(cronSchedule string, fallback string, jobName string, logger *zap.SugaredLogger) cron.Schedule {
	parser := cron.NewParser(cron.Second | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	schedule, err := parser.Parse(cronSchedule)
	if err != nil {
		logger.Errorw("Failed to parse cron schedule, using fallback", "job", jobName, "schedule", cronSchedule, "fallback", fallback, "error", err)
		schedule, _ = parser.Parse(fallback)
	}
	return schedule
}

func NewDueSoonCheckerPeriodicJob(schedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	sched := parseCronScheduleWithFallback(schedule, "0 0 8 * * *", "due-soon checker", logger)

	return river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return &DueSoonCheckerArgs{}, &river.InsertOpts{
				Queue:       "email",
				MaxAttempts: 3,
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func NewWorkflowTaskDigestPeriodicJob(schedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	sched := parseCronScheduleWithFallback(schedule, "0 0 8 * * *", "workflow task digest", logger)

	return river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return &WorkflowTaskDigestCheckerArgs{}, &river.InsertOpts{
				Queue:       "digest",
				MaxAttempts: 3,
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func NewRiskReviewDeadlineReminderPeriodicJob(schedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	sched := parseCronScheduleWithFallback(schedule, "0 0 8 * * *", "risk review deadline reminder scanner", logger)

	return river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return &RiskReviewDeadlineReminderScannerArgs{}, &river.InsertOpts{
				Queue:       "risk",
				MaxAttempts: 3,
				UniqueOpts: river.UniqueOpts{
					ByArgs:   true,
					ByPeriod: 24 * time.Hour,
				},
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func NewRiskReviewOverdueEscalationPeriodicJob(schedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	sched := parseCronScheduleWithFallback(schedule, "0 0 9 * * *", "risk review overdue escalation scanner", logger)

	return river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return &RiskReviewOverdueEscalationScannerArgs{}, &river.InsertOpts{
				Queue:       "risk",
				MaxAttempts: 3,
				UniqueOpts: river.UniqueOpts{
					ByArgs:   true,
					ByPeriod: 24 * time.Hour,
				},
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func NewRiskStaleScannerPeriodicJob(schedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	sched := parseCronScheduleWithFallback(schedule, "0 0 10 * * 1", "risk stale scanner", logger)

	return river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return &RiskStaleRiskScannerArgs{}, &river.InsertOpts{
				Queue:       "risk",
				MaxAttempts: 3,
				UniqueOpts: river.UniqueOpts{
					ByArgs:   true,
					ByPeriod: 7 * 24 * time.Hour,
				},
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func NewRiskEvidenceReconciliationPeriodicJob(schedule string, logger *zap.SugaredLogger) *river.PeriodicJob {
	sched := parseCronScheduleWithFallback(schedule, "0 30 10 * * *", "risk evidence reconciliation scanner", logger)

	return river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return &RiskEvidenceReconciliationScannerArgs{}, &river.InsertOpts{
				Queue:       "risk",
				MaxAttempts: 3,
				UniqueOpts: river.UniqueOpts{
					ByArgs:   true,
					ByPeriod: 24 * time.Hour,
				},
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func NewRiskOpenDigestPeriodicJob(schedule string, windowKind string, logger *zap.SugaredLogger) *river.PeriodicJob {
	window := normalizeRiskDigestWindow(windowKind)
	fallback := riskDigestPeriodicDailyFallback
	byPeriod := riskDigestDailyPeriod
	if window == riskDigestWindowWeekly {
		fallback = "0 0 0 * * 1"
		byPeriod = riskDigestWeeklyPeriod
	}
	sched := parseCronScheduleWithFallback(schedule, fallback, "risk open digest scheduler", logger)

	return river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return &RiskOpenDigestSchedulerArgs{}, &river.InsertOpts{
				Queue:       "risk",
				MaxAttempts: 3,
				UniqueOpts: river.UniqueOpts{
					ByArgs:   true,
					ByPeriod: byPeriod,
				},
			}
		},
		&river.PeriodicJobOpts{
			RunOnStart: false,
		},
	)
}

func periodicJobsFromConfig(cfg *config.Config, logger *zap.SugaredLogger) []*river.PeriodicJob {
	var periodicJobs []*river.PeriodicJob
	if cfg == nil {
		return periodicJobs
	}
	if cfg.DigestEnabled {
		periodicJobs = append(periodicJobs, NewDigestPeriodicJob(cfg.DigestSchedule, logger))
	}
	if cfg.Workflow != nil && cfg.Workflow.SchedulerEnabled {
		periodicJobs = append(periodicJobs, NewWorkflowSchedulerPeriodicJob(cfg.Workflow.Schedule, logger))
	}
	if cfg.Workflow != nil && cfg.Workflow.DueSoonEnabled {
		periodicJobs = append(periodicJobs, NewDueSoonCheckerPeriodicJob(cfg.Workflow.DueSoonSchedule, logger))
	}
	if cfg.Workflow != nil && cfg.Workflow.TaskDigestEnabled {
		periodicJobs = append(periodicJobs, NewWorkflowTaskDigestPeriodicJob(cfg.Workflow.TaskDigestSchedule, logger))
	}
	if cfg.Risk != nil && cfg.Risk.ReviewDeadlineReminderEnabled {
		periodicJobs = append(periodicJobs, NewRiskReviewDeadlineReminderPeriodicJob(cfg.Risk.ReviewDeadlineReminderSchedule, logger))
	}
	if cfg.Risk != nil && cfg.Risk.ReviewOverdueEscalationEnabled {
		periodicJobs = append(periodicJobs, NewRiskReviewOverdueEscalationPeriodicJob(cfg.Risk.ReviewOverdueEscalationSchedule, logger))
	}
	if cfg.Risk != nil && cfg.Risk.StaleRiskScannerEnabled {
		periodicJobs = append(periodicJobs, NewRiskStaleScannerPeriodicJob(cfg.Risk.StaleRiskScannerSchedule, logger))
	}
	if cfg.Risk != nil && cfg.Risk.EvidenceReconciliationEnabled {
		periodicJobs = append(periodicJobs, NewRiskEvidenceReconciliationPeriodicJob(cfg.Risk.EvidenceReconciliationSchedule, logger))
	}
	if cfg.Risk != nil && cfg.Risk.OpenDigestEnabled {
		periodicJobs = append(periodicJobs, NewRiskOpenDigestPeriodicJob(cfg.Risk.OpenDigestSchedule, cfg.Risk.OpenDigestWindow, logger))
	}
	// POAM periodic jobs (BCH-1186 Phase 3)
	if cfg.Poam != nil && cfg.Poam.DeadlineReminderEnabled {
		periodicJobs = append(periodicJobs, NewPoamDeadlineReminderPeriodicJob(cfg.Poam.DeadlineReminderSchedule, logger))
	}
	if cfg.Poam != nil && cfg.Poam.OverdueTransitionEnabled {
		periodicJobs = append(periodicJobs, NewPoamOverdueTransitionPeriodicJob(cfg.Poam.OverdueTransitionSchedule, logger))
	}
	if cfg.Poam != nil && cfg.Poam.MilestoneOverdueEnabled {
		periodicJobs = append(periodicJobs, NewMilestoneOverduePeriodicJob(cfg.Poam.MilestoneOverdueSchedule, logger))
	}
	// POAM digest periodic job (BCH-1186 Phase 4)
	if cfg.Poam != nil && cfg.Poam.OpenDigestEnabled {
		periodicJobs = append(periodicJobs, NewPoamOpenDigestPeriodicJob(cfg.Poam.OpenDigestSchedule, logger))
	}
	// Agent instance pruning (R37); LoadAgentsConfig enables it by default.
	if cfg.Agents != nil && cfg.Agents.InstancePruneEnabled {
		periodicJobs = append(periodicJobs, NewAgentInstancePrunePeriodicJob(cfg.Agents.InstancePruneSchedule, logger))
	}
	return periodicJobs
}

func buildRiverConfig(cfg *config.WorkerConfig, workers *river.Workers, periodicJobs []*river.PeriodicJob, aiCfg *config.AIConfig, evidenceBatchCfg *config.EvidenceBatchConfig) river.Config {
	evidenceBatchWorkers := config.DefaultEvidenceBatchWorkers
	if evidenceBatchCfg != nil && evidenceBatchCfg.Workers > 0 {
		evidenceBatchWorkers = evidenceBatchCfg.Workers
	}
	riverConfig := river.Config{
		PollOnly: cfg.UsePolling,
		Queues: map[string]river.QueueConfig{
			"email": {
				MaxWorkers: cfg.Workers,
			},
			"slack": {
				MaxWorkers: cfg.Workers,
			},
			"digest": {
				MaxWorkers: 1,
			},
			"scheduler": {
				MaxWorkers: 1,
			},
			"workflow": {
				MaxWorkers: 2,
			},
			"steps": {
				MaxWorkers: 10,
			},
			"risk": {
				MaxWorkers: 20,
			},
			"poam": {
				MaxWorkers: 10,
			},
			EvidenceBatchQueue: {
				MaxWorkers: evidenceBatchWorkers,
			},
		},
		Workers:      workers,
		PeriodicJobs: periodicJobs,
	}
	if aiCfg != nil && aiCfg.Enabled {
		maxWorkers := aiCfg.QueueWorkers
		if maxWorkers <= 0 {
			maxWorkers = config.DefaultAIConfig().QueueWorkers
		}
		riverConfig.Queues[DashboardSuggestionQueue] = river.QueueConfig{
			MaxWorkers: maxWorkers,
		}
	}
	return riverConfig
}

func evidenceBatchConfigFromConfig(cfg *config.Config) *config.EvidenceBatchConfig {
	if cfg == nil {
		return nil
	}
	return cfg.EvidenceBatch
}

func aiConfigFromConfig(cfg *config.Config) *config.AIConfig {
	if cfg == nil {
		return nil
	}
	return cfg.AI
}

func (s *Service) emailQueue() string {
	queue := s.config.Queue
	if queue == "" {
		return "email"
	}

	return queue
}

func (s *Service) slackQueue() string {
	return "slack"
}

// EnqueueWorkflowTaskAssigned enqueues a single workflow-task-assigned wrapper job.
// That worker resolves channels and fans out to provider-ready downstream jobs.
// Implements the workflow.NotificationEnqueuer interface.
func (s *Service) EnqueueWorkflowTaskAssigned(ctx context.Context, stepExecution *workflows.StepExecution) error {
	if !s.config.Enabled || s.client == nil {
		return nil
	}

	if stepExecution == nil {
		return nil
	}

	// Only enqueue for user or email-type assignees
	if (stepExecution.AssignedToType != workflows.AssignmentTypeUser.String() &&
		stepExecution.AssignedToType != workflows.AssignmentTypeEmail.String()) ||
		stepExecution.AssignedToID == "" {
		return nil
	}

	args := WorkflowTaskAssignedArgs{
		AssignedToType:  stepExecution.AssignedToType,
		UserID:          stepExecution.AssignedToID,
		StepExecutionID: stepExecution.ID.String(),
	}

	_, err := s.client.InsertMany(ctx, workflowTaskAssignedInsertParams(args))
	if err != nil {
		return fmt.Errorf("failed to enqueue workflow-task-assigned job: %w", err)
	}

	return nil
}

// EnqueueWorkflowExecutionFailed enqueues a workflow-execution-failed notification job.
// Implements the workflow.NotificationEnqueuer interface.
func (s *Service) EnqueueWorkflowExecutionFailed(ctx context.Context, execution *workflows.WorkflowExecution) error {
	if !s.config.Enabled || s.client == nil {
		return nil
	}

	if execution == nil || execution.ID == nil {
		return nil
	}

	args := &WorkflowExecutionFailedArgs{
		WorkflowExecutionID: execution.ID.String(),
	}

	_, err := s.client.InsertMany(ctx, []river.InsertManyParams{
		{Args: args, InsertOpts: JobInsertOptionsForWorkflowNotification()},
	})
	if err != nil {
		return fmt.Errorf("failed to enqueue workflow-execution-failed job: %w", err)
	}

	return nil
}

// EnqueueSendEmail enqueues a send email job
func (s *Service) EnqueueSendEmail(ctx context.Context, args *SendEmailArgs) error {
	if !s.config.Enabled {
		return fmt.Errorf("worker service is disabled")
	}

	if s.client == nil {
		return fmt.Errorf("worker client is not initialized")
	}

	// Use configured retry policy or default to 5 attempts
	maxAttempts := s.config.RetryPolicy.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = 5
	}

	// Use InsertMany which doesn't require a transaction
	_, err := s.client.InsertMany(ctx, []river.InsertManyParams{
		{Args: args, InsertOpts: JobInsertOptionsWithRetry(s.emailQueue(), maxAttempts)},
	})
	if err != nil {
		return fmt.Errorf("failed to enqueue send email job: %w", err)
	}
	return nil
}

// EnqueueNotificationEmail enqueues a provider-ready notification email delivery.
func (s *Service) EnqueueNotificationEmail(ctx context.Context, delivery emailprovider.Delivery) ([]int64, error) {
	if !s.config.Enabled {
		return nil, fmt.Errorf("worker service is disabled")
	}
	if s.client == nil {
		return nil, fmt.Errorf("worker client is not initialized")
	}
	if err := delivery.Validate(); err != nil {
		return nil, err
	}

	maxAttempts := s.config.RetryPolicy.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = 5
	}

	results, err := s.client.InsertMany(ctx, notificationEmailInsertParams(delivery, s.emailQueue(), maxAttempts))
	if err != nil {
		return nil, fmt.Errorf("failed to enqueue notification email delivery: %w", err)
	}

	return jobIDsFromInsertResults(results), nil
}

// EnqueueNotificationSlack enqueues a provider-ready notification Slack delivery.
func (s *Service) EnqueueNotificationSlack(ctx context.Context, delivery slackprovider.Delivery) ([]int64, error) {
	if !s.config.Enabled {
		return nil, fmt.Errorf("worker service is disabled")
	}
	if s.client == nil {
		return nil, fmt.Errorf("worker client is not initialized")
	}
	if err := delivery.Validate(); err != nil {
		return nil, err
	}

	maxAttempts := s.config.RetryPolicy.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = 5
	}

	params, err := notificationSlackInsertParams(delivery, s.slackQueue(), maxAttempts)
	if err != nil {
		return nil, err
	}

	results, err := s.client.InsertMany(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("failed to enqueue notification slack delivery: %w", err)
	}

	return jobIDsFromInsertResults(results), nil
}

func jobIDsFromInsertResults(results []*rivertype.JobInsertResult) []int64 {
	jobIDs := make([]int64, 0, len(results))
	for _, result := range results {
		if result == nil || result.Job == nil {
			continue
		}
		jobIDs = append(jobIDs, result.Job.ID)
	}
	return jobIDs
}

func notificationInsertOpts(queue string, maxAttempts int, metadata notification.TransportMetadata) *river.InsertOpts {
	opts := JobInsertOptionsWithRetry(queue, maxAttempts)

	if uniqueOpts, ok := notificationDeliveryUniqueOpts(metadata); ok {
		opts.UniqueOpts = uniqueOpts
	}

	return opts
}

func notificationDeliveryUniqueOpts(metadata notification.TransportMetadata) (river.UniqueOpts, bool) {
	if metadata.CorrelationID == "" {
		return river.UniqueOpts{}, false
	}

	switch metadata.SourceJobKind {
	case JobTypeWorkflowTaskAssigned:
		return river.UniqueOpts{
			ByArgs:   true,
			ByPeriod: 5 * time.Minute,
		}, true
	case JobTypeWorkflowTaskDueSoon:
		return river.UniqueOpts{
			ByArgs:   true,
			ByPeriod: 24 * time.Hour,
		}, true
	case JobTypeWorkflowDueSoonChecker:
		return river.UniqueOpts{
			ByArgs:   true,
			ByPeriod: 24 * time.Hour,
		}, true
	case JobTypeWorkflowTaskDigest,
		JobTypeWorkflowExecutionFailed,
		JobTypeRiskReviewDueReminder,
		JobTypeRiskReviewOverdueEscalation,
		JobTypeRiskStaleOpenReminder,
		JobTypeRiskOpenDigest,
		JobTypePoamDeadlineReminder,
		JobTypePoamOverdueNotification,
		JobTypeMilestoneOverdueReminder,
		JobTypePoamOpenDigest:
		return river.UniqueOpts{
			ByArgs: true,
		}, true
	}

	return river.UniqueOpts{}, false
}

func notificationEmailInsertParams(delivery emailprovider.Delivery, queue string, maxAttempts int) []river.InsertManyParams {
	args := &SendEmailArgs{
		From:             delivery.Content.From,
		To:               []string{delivery.To},
		Subject:          delivery.Content.Subject,
		HTMLBody:         delivery.Content.HTMLBody,
		TextBody:         delivery.Content.TextBody,
		Attachments:      delivery.Content.Attachments,
		Headers:          delivery.Content.Headers,
		NotificationKind: string(delivery.Metadata.NotificationKind),
		RecipientUserID:  delivery.Metadata.RecipientUserID,
		CorrelationID:    delivery.Metadata.CorrelationID,
		SourceJobKind:    delivery.Metadata.SourceJobKind,
		SourceJobID:      delivery.Metadata.SourceJobID,
	}

	return []river.InsertManyParams{
		{
			Args:       args,
			InsertOpts: notificationInsertOpts(queue, maxAttempts, delivery.Metadata),
		},
	}
}

func notificationSlackInsertParams(delivery slackprovider.Delivery, queue string, maxAttempts int) ([]river.InsertManyParams, error) {
	args := &SendSlackArgs{
		Channel:          delivery.Channel,
		TargetType:       delivery.TargetType,
		Text:             delivery.Content.Text,
		Blocks:           slackBlocksFromProviderDelivery(delivery),
		NotificationKind: string(delivery.Metadata.NotificationKind),
		RecipientUserID:  delivery.Metadata.RecipientUserID,
		CorrelationID:    delivery.Metadata.CorrelationID,
		SourceJobKind:    delivery.Metadata.SourceJobKind,
		SourceJobID:      delivery.Metadata.SourceJobID,
	}

	jobArgs, err := selectSlackJobArgs(*args)
	if err != nil {
		return nil, err
	}

	return []river.InsertManyParams{
		{
			Args:       jobArgs,
			InsertOpts: notificationInsertOpts(queue, maxAttempts, delivery.Metadata),
		},
	}, nil
}

func slackBlocksFromProviderDelivery(delivery slackprovider.Delivery) slack.Blocks {
	return slack.Blocks{
		BlockSet: append([]slack.Block(nil), delivery.Content.Blocks...),
	}
}

// EnqueueSendEmailFrom enqueues a send email from provider job
func (s *Service) EnqueueSendEmailFrom(ctx context.Context, args *SendEmailFromArgs) error {
	if !s.config.Enabled {
		return fmt.Errorf("worker service is disabled")
	}

	if s.client == nil {
		return fmt.Errorf("worker client is not initialized")
	}

	// Use configured retry policy or default to 5 attempts
	maxAttempts := s.config.RetryPolicy.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = 5
	}

	// Use InsertMany which doesn't require a transaction
	_, err := s.client.InsertMany(ctx, []river.InsertManyParams{
		{Args: args, InsertOpts: JobInsertOptionsWithRetry(s.emailQueue(), maxAttempts)},
	})
	if err != nil {
		return fmt.Errorf("failed to enqueue send email from job: %w", err)
	}
	return nil
}

// EnqueueRiskProcessEvidence enqueues a risk process evidence job
func (s *Service) EnqueueRiskProcessEvidence(ctx context.Context, evidenceID uuid.UUID, evidenceEnd, status string) error {
	if !s.config.Enabled || s.client == nil {
		return nil
	}

	args := &RiskProcessEvidenceArgs{
		EvidenceID:  evidenceID,
		EvidenceEnd: evidenceEnd,
		Status:      status,
	}

	_, err := s.client.InsertMany(ctx, []river.InsertManyParams{
		{Args: args, InsertOpts: JobInsertOptionsForRiskProcessEvidence()},
	})
	if err != nil {
		return fmt.Errorf("failed to enqueue risk process evidence job: %w", err)
	}

	return nil
}

// EnqueueOrphanedRiskCleanup enqueues a job to remediate orphaned risks when an SSP's
// profile binding changes. Active jobs are deduped by (ssp_id, old_profile_id, new_profile_id):
// repeated equivalent changes collapse to one job, while changes involving different profiles
// can produce independent jobs.
func (s *Service) EnqueueOrphanedRiskCleanup(ctx context.Context, sspID uuid.UUID, oldProfileID, newProfileID *uuid.UUID) error {
	if !s.config.Enabled || s.client == nil {
		return nil
	}
	args := RiskOrphanedCleanupArgs{
		SSPID:        sspID,
		OldProfileID: oldProfileID,
		NewProfileID: newProfileID,
	}
	_, err := s.client.InsertMany(ctx, []river.InsertManyParams{
		{Args: args, InsertOpts: JobInsertOptionsForRiskOrphanedCleanup()},
	})
	if err != nil {
		return fmt.Errorf("failed to enqueue orphaned risk cleanup job for ssp %s: %w", sspID, err)
	}
	return nil
}

// EnqueueLeverageDriftNotification enqueues one leverage-drift notification job per
// resolved owner of riskID (BCH-1341). Resolution reuses the same risk-owner mechanism
// every other risk notification is targeted at (resolveRiskOwnerUserIDsBatch) — a drift
// risk is a plain risks.Risk row, so no new "who owns this SSP" concept is needed. A risk
// with no assigned owner yet enqueues no job (nobody to notify), consistent with how
// every other owner-directed risk notification behaves. Plain uuid.UUID/string
// parameters (not a shared struct) so *worker.Service can satisfy
// oscal.SSPJobEnqueuer's method signature without a circular import.
func (s *Service) EnqueueLeverageDriftNotification(ctx context.Context, riskID, linkID uuid.UUID, reason string) error {
	if !s.config.Enabled || s.client == nil {
		return nil
	}

	var risk riskrel.Risk
	if err := s.db.WithContext(ctx).First(&risk, "id = ?", riskID).Error; err != nil {
		return fmt.Errorf("failed to load drift risk for notification enqueue: %w", err)
	}

	ownersByRiskID, err := resolveRiskOwnerUserIDsBatch(ctx, s.db, []riskrel.Risk{risk})
	if err != nil {
		return fmt.Errorf("failed to resolve drift risk owners: %w", err)
	}

	owners := ownersByRiskID[riskID]
	if len(owners) == 0 {
		return nil
	}

	params := make([]river.InsertManyParams, 0, len(owners))
	for _, ownerID := range owners {
		params = append(params, river.InsertManyParams{
			Args: LeverageDriftNotificationArgs{
				RiskID:      riskID,
				LinkID:      linkID,
				OwnerUserID: ownerID,
				Reason:      reason,
			},
			InsertOpts: JobInsertOptionsForLeverageDriftNotification(),
		})
	}

	if _, err := s.client.InsertMany(ctx, params); err != nil {
		return fmt.Errorf("failed to enqueue leverage drift notification jobs for risk %s: %w", riskID, err)
	}
	return nil
}

func (s *Service) EnqueueDashboardSuggestionCells(ctx context.Context, runID uuid.UUID, cellCount int) error {
	if s == nil || s.config == nil || !s.config.Enabled || s.client == nil || !s.aiEnabled {
		return ErrDashboardSuggestionWorkerDisabled
	}
	if cellCount <= 0 {
		return nil
	}

	params := make([]river.InsertManyParams, 0, cellCount)
	for cellIndex := 0; cellIndex < cellCount; cellIndex++ {
		params = append(params, river.InsertManyParams{
			Args: DashboardSuggestionCellArgs{
				RunID:     runID,
				CellIndex: cellIndex,
			},
			InsertOpts: JobInsertOptionsForDashboardSuggestionCell(),
		})
	}

	if _, err := s.client.InsertMany(ctx, params); err != nil {
		if errors.Is(err, ErrDashboardSuggestionWorkerDisabled) {
			return err
		}
		if errors.Is(err, ErrDashboardSuggestionWorkerNotRegistered) ||
			strings.Contains(strings.ToLower(err.Error()), "worker is not registered") {
			return ErrDashboardSuggestionWorkerNotRegistered
		}
		return fmt.Errorf("failed to enqueue dashboard suggestion cell jobs for run %s: %w", runID, err)
	}
	return nil
}
