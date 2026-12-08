package handler

import (
	"log"

	"github.com/compliance-framework/api/internal/api"
	templatehandlers "github.com/compliance-framework/api/internal/api/handler/templates"
	"github.com/compliance-framework/api/internal/api/handler/workflows"
	"github.com/compliance-framework/api/internal/api/middleware"
	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/digest"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/notification"
	"github.com/compliance-framework/api/internal/service/relational/agentcfg"
	artifactsvc "github.com/compliance-framework/api/internal/service/relational/artifacts"
	evidencesvc "github.com/compliance-framework/api/internal/service/relational/evidence"
	poamsvc "github.com/compliance-framework/api/internal/service/relational/poam"
	riskrel "github.com/compliance-framework/api/internal/service/relational/risks"
	"github.com/compliance-framework/api/internal/service/relational/sspscope"
	workflowsvc "github.com/compliance-framework/api/internal/service/relational/workflows"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/workflow"
	"github.com/labstack/echo/v5"
	echomiddleware "github.com/labstack/echo/v5/middleware"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// APIServices contains all services needed by API handlers
type APIServices struct {
	EvidenceService            *evidencesvc.EvidenceService
	RiskEnqueuer               evidencesvc.RiskJobEnqueuer
	DigestService              *digest.Service
	WorkflowManager            *workflow.Manager
	NotificationEnqueuer       workflow.NotificationEnqueuer
	NotificationWorkerEnqueuer notification.WorkerEnqueuer
	DAGExecutor                *workflow.DAGExecutor
	// EvidenceBatchQueue processes POST /evidence/batches in the background (the worker
	// service). When nil, batch requests answer 503.
	EvidenceBatchQueue EvidenceBatchQueue
	// SSPTemplateRunEnqueuer queues manual SSP template discovery runs (the worker
	// service). When nil, the run route answers 503.
	SSPTemplateRunEnqueuer templatehandlers.SSPTemplateRunEnqueuer
	// PEP is the shared, config-selected Policy Enforcement Point used by every guarded
	// route. cmd/run.go builds it once (around the configured PDP) and passes it in; when
	// nil (e.g. test suites) RegisterHandlers falls back to a builtin-backed PEP, which
	// reproduces the prior access rules with no behavior change.
	PEP *middleware.PEP
	// RulesLifecycle applies rule and rule action changes to effects (the effect engine).
	// When nil, rules are saved without touching effects.
	RulesLifecycle rules.Lifecycle
	// EffectorSigner signs deliveries and publishes the delivery keys. When nil and
	// effectors are on, it's loaded from CCF_EFFECTOR_SIGNING_KEY.
	EffectorSigner *effector.Signer
	// EffectorJobs enqueues effector verification (the worker service). When nil,
	// verification isn't enqueued.
	EffectorJobs effector.Jobs
}

func RegisterHandlers(server *api.Server, logger *zap.SugaredLogger, db *gorm.DB, config *config.Config, services *APIServices) {
	if services == nil {
		services = &APIServices{}
	}
	// Default EvidenceService when callers (e.g. test suites) don't provide one.
	if services.EvidenceService == nil {
		services.EvidenceService = evidencesvc.NewEvidenceService(db, logger, config, services.RiskEnqueuer)
	}

	// Central authorization: every guarded route enforces via the shared, config-selected
	// PEP (built once in cmd/run.go). Routes call pep.Authorize(resource, action) — or a
	// resource-bound guard, pep.For(resource) — instead of ad-hoc checks. When no PEP is
	// supplied (test suites), fall back to a builtin-backed PEP, which reproduces the prior
	// access rules with no behavior change.
	pep := services.PEP
	if pep == nil {
		failMode := authz.FailClosed
		if config.Authz != nil {
			failMode = authz.ParseFailMode(config.Authz.FailMode)
		}
		pep = middleware.NewPEP(authz.NewBuiltin(db, config, logger), failMode, logger)
	}
	pdp := pep.PDP()
	failMode := pep.FailMode()
	authzManifest, err := authz.DefaultManifest()
	if err != nil {
		logger.Fatalw("Failed to load authorization manifest", "error", err)
	}

	healthHandler := NewHealthHandler(logger, db).WithPDP(pdp)
	healthHandler.Register(server.API().Group("/health"))

	// /me/permissions: the authenticated subject's allowed (resource, action) pairs via a
	// single batch PDP call, so the UI can hide actions the user can't perform (BCH-1318).
	permissionsHandler := NewPermissionsHandler(pdp, authzManifest, failMode, logger)
	meGroup := server.API().Group("/me")
	meGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	permissionsHandler.Register(meGroup, pep.For(authz.ResourceUser))

	filterHandler := NewFilterHandler(logger, db).WithPDP(pdp).WithEvidenceService(services.EvidenceService)
	filterGroup := server.API().Group("/filters")
	filterGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	filterHandler.Register(filterGroup, pep.For(authz.ResourceFilter))
	// The preview discloses evidence-derived state, so it also needs evidence read.
	filterHandler.RegisterBadgePreview(filterGroup, pep.For(authz.ResourceFilter), pep.For(authz.ResourceEvidence))
	// Published badges are deliberately anonymous, whatever StrictDisablePublicAgentEndpoints
	// says: publication (filter:publish) is the access gate. Keep this group free of auth
	// middleware and of every other route.
	filterHandler.RegisterPublicBadges(server.API().Group("/public/badges"))

	// Policies & Procedures + Compliance Lineage.
	controlLinkHandler := NewControlLinkHandler(logger, db)
	controlLinkGroup := server.API().Group("/control-links")
	controlLinkGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	controlLinkHandler.Register(controlLinkGroup, pep.For(authz.ResourceControlLink))

	lineageHandler := NewLineageHandler(logger, db).WithEngineCache(lineageConfigOrDefault(config.Lineage))
	lineageGroup := server.API().Group("/lineage")
	lineageGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	lineageHandler.Register(lineageGroup, pep.For(authz.ResourceLineage))

	// Agent remote configuration (overlay revisions + reporting instances).
	agentCfgSvc := agentcfg.NewService(db, agentcfg.SettingsFromConfig(config), logger)
	agentGuard := pep.For(authz.ResourceAgent)

	effectorSigner := services.EffectorSigner
	if effectorSigner == nil && config.Effector.Enabled() {
		effectorSigner, err = effector.LoadSigner(config.Effector)
		if err != nil {
			logger.Fatalw("Failed to load the effector signing key", "error", err)
		}
	}
	effectorSvc := effector.NewService(db, config, effectorSigner, services.EffectorJobs, agentCfgSvc, logger)
	heartbeatHandler := NewHeartbeatHandler(logger, db).WithAgentInstances(agentCfgSvc).WithEffector(effectorSvc)
	heartbeatGuard := pep.For(authz.ResourceHeartbeat)
	agentIngestMiddleware := middleware.AgentJWTOrPublicMiddleware(db, config.JWTPublicKey, !config.StrictDisablePublicAgentEndpoints)
	heartbeatHandler.RegisterCreate(server.API().Group("/agent/heartbeat"), agentIngestMiddleware, heartbeatGuard.Do(authz.ActionIngest))
	// Keep the legacy operator-facing metrics route stable while protecting it with user auth.
	heartbeatHandler.RegisterOverTime(server.API().Group("/agent/heartbeat"), middleware.JWTMiddleware(config.JWTPublicKey), heartbeatGuard.Read())

	riskService := riskrel.NewRiskService(db)
	riskGuard := pep.For(authz.ResourceRisk)

	artifactService := artifactsvc.NewService(db)
	evidenceHandler := NewEvidenceHandler(logger, services.EvidenceService, riskService).WithArtifactService(artifactService)
	evidenceGuard := pep.For(authz.ResourceEvidence)

	// Batches are stored in the background, signed as their submitter, and read back only
	// by them, so unlike single evidence ingest they always need a user or agent token.
	if services.EvidenceBatchQueue != nil {
		batchCfg := evidenceBatchConfig(config)
		batchService := evidencesvc.NewBatchService(db, logger, services.EvidenceBatchQueue, evidenceHandler.storeBatchItem, batchCfg.ChunkSize)
		services.EvidenceBatchQueue.SetEvidenceBatchProcessor(batchService)
		evidenceHandler.WithBatchService(batchService, batchCfg.MaxItems, pep.PDP())
	}
	evidenceHandler.RegisterBatchRoutes(
		server.API().Group("/evidence/batches"),
		middleware.OptionalUserOrAgentJWTMiddleware(db, config.JWTPublicKey, false),
		evidenceGuard.Create(),
	)
	evidenceGroup := server.API().Group("/evidence")
	evidenceHandler.RegisterCreate(
		evidenceGroup,
		middleware.OptionalUserOrAgentJWTMiddleware(db, config.JWTPublicKey, !config.StrictDisablePublicAgentEndpoints),
		evidenceGuard.Create(),
	)
	// Read routes carry no group auth (intentionally public); attach optional auth so a token,
	// when present, identifies the subject for cedar while builtin still allows anonymous reads.
	evidenceHandler.RegisterReadRoutes(
		evidenceGroup,
		middleware.OptionalUserOrAgentJWTMiddleware(db, config.JWTPublicKey, !config.StrictDisablePublicAgentEndpoints),
		evidenceGuard.Read(),
	)
	// Rego playback is open to users, agents and (when public agent endpoints are allowed)
	// anonymous callers, through the same optional auth as evidence ingest. The handler
	// reads its own body with a size limit and bounds concurrency and evaluation time.
	if playbackConfig := playbackConfigOrDefault(config.Playback); playbackConfig.Enabled {
		playbackHandler := NewPlaybackHandler(logger, playbackConfig)
		playbackHandler.Register(
			server.API().Group("/playback"),
			middleware.OptionalUserOrAgentJWTMiddleware(db, config.JWTPublicKey, !config.StrictDisablePublicAgentEndpoints),
			pep.For(authz.ResourcePlayback).Do(authz.ActionExecute),
		)
		// Playing back stored evidence returns its raw input, so, like artifact reads, it
		// needs any user or agent token.
		playbackHandler.WithEvidencePlayback(services.EvidenceService, artifactService)
		playbackHandler.RegisterEvidence(
			server.API().Group("/evidence"),
			middleware.OptionalUserOrAgentJWTMiddleware(db, config.JWTPublicKey, false),
			pep.For(authz.ResourceArtifact).Read(),
		)
	}

	// Policy evaluation artifacts. Uploads take the same auth as the other agent ingest
	// routes, so agents running without credentials while public agent endpoints are allowed
	// can store the artifacts their evidence refers to. Reads need any user or agent token.
	artifactHandler := NewArtifactHandler(logger, artifactService, config.Artifact)
	artifactGuard := pep.For(authz.ResourceArtifact, middleware.ResourceIDParam("digest"))
	artifactHandler.RegisterAgent(
		server.API().Group("/agent/artifacts"),
		agentIngestMiddleware,
		artifactGuard.Do(authz.ActionIngest),
	)
	artifactHandler.RegisterRead(
		server.API().Group("/artifacts"),
		middleware.OptionalUserOrAgentJWTMiddleware(db, config.JWTPublicKey, false),
		artifactGuard.Read(),
	)

	evidenceSignatureGroup := server.API().Group("/evidence")
	evidenceSignatureGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	evidenceHandler.RegisterSignatureRoutes(evidenceSignatureGroup, evidenceGuard.Read())

	// Subjects lists user and party names, so unlike the evidence reads it needs a logged-in
	// user as well as evidence read.
	subjectHandler := NewSubjectHandler(logger, db)
	subjectGroup := server.API().Group("/subjects")
	subjectGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	subjectHandler.Register(subjectGroup, evidenceGuard.Read())

	// Evidence→risk lookups return risk register data, so they need auth and the risk
	// read guard rather than joining the intentionally anonymous evidence read routes.
	evidenceRiskGroup := server.API().Group("/evidence")
	evidenceRiskGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	evidenceHandler.RegisterRiskRoutes(evidenceRiskGroup, riskGuard.Read())

	// An SSP's in-scope evidence lives on the SSP group and needs a logged-in user with SSP
	// read, rather than joining the intentionally anonymous evidence read routes.
	evidenceHandler.RegisterSSPScopedRoutes(
		server.API().Group("/oscal/system-security-plans"),
		sspscope.NewService(db),
		middleware.JWTMiddleware(config.JWTPublicKey),
		pep.For(authz.ResourceSSP).Read(),
	)

	poamService := poamsvc.NewPoamService(db)
	poamHandler := NewPoamItemsHandler(poamService, riskService, logger)
	// Flat route: /api/poam-items (supports ?sspId= query filter)
	poamGroup := server.API().Group("/poam-items")
	poamGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	poamGuard := pep.For(authz.ResourcePoamItem)
	poamHandler.Register(poamGroup, poamGuard)
	// SSP-scoped route: /api/system-security-plans/:sspId/poam-items
	// The :sspId path param is automatically injected into list/create filters.
	sspPoamGroup := server.API().Group("/system-security-plans/:sspId/poam-items")
	sspPoamGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	poamHandler.RegisterSSPScoped(sspPoamGroup, poamGuard)

	riskHandler := NewRiskHandler(logger, db, poamService, riskService)
	riskGroup := server.API().Group("/risks")
	riskGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	riskHandler.Register(riskGroup, riskGuard)

	sspRiskGroup := server.API().Group("/oscal/system-security-plans/:sspId/risks")
	sspRiskGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	riskHandler.RegisterSSPScoped(sspRiskGroup, riskGuard)
	riskTemplateHandler := templatehandlers.NewRiskTemplateHandler(logger, db)
	riskTemplateGroup := server.API().Group("/admin/risk-templates")
	riskTemplateGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	riskTemplateGroup.Use(pep.Authorize(authz.ResourceAdmin, authz.ActionManage))
	riskTemplateHandler.Register(riskTemplateGroup)

	agentRiskTemplateGroup := server.API().Group("/agent/risk-templates")
	// Agent-facing batch upsert reconciles the template set → update of risk-template.
	riskTemplateHandler.RegisterAgent(agentRiskTemplateGroup, agentIngestMiddleware, pep.For(authz.ResourceRiskTemplate).Update())

	subjectTemplateHandler := templatehandlers.NewSubjectTemplateHandler(logger, db)
	subjectTemplateGroup := server.API().Group("/admin/subject-templates")
	subjectTemplateGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	subjectTemplateGroup.Use(pep.Authorize(authz.ResourceAdmin, authz.ActionManage))
	subjectTemplateHandler.Register(subjectTemplateGroup)

	sspTemplateGroup := server.API().Group("/admin/ssp-templates")
	sspTemplateGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	sspTemplateGroup.Use(pep.Authorize(authz.ResourceAdmin, authz.ActionManage))
	templatehandlers.NewSSPTemplateHandler(logger, db, services.SSPTemplateRunEnqueuer, config.SSPTemplate).Register(sspTemplateGroup)

	agentSubjectTemplateGroup := server.API().Group("/agent/subject-templates")
	subjectTemplateHandler.RegisterAgent(agentSubjectTemplateGroup, agentIngestMiddleware, pep.For(authz.ResourceSubjectTemplate).Update())

	// Effector rules: rule:read/create/update/delete, user sessions only.
	rulesHandler, err := NewRulesHandler(logger, db, config, pdp, services.RulesLifecycle)
	if err != nil {
		logger.Fatalw("Failed to build the rules CEL environment", "error", err)
	}
	ruleGuard := pep.For(authz.ResourceRule)
	rulesGroup := server.API().Group("/rules")
	rulesGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	rulesHandler.Register(rulesGroup, ruleGuard)

	// Effects of rules: rule:read to view, rule:update to redeliver.
	effectsHandler := NewEffectsHandler(logger, db, config).WithJobs(services.EffectorJobs)
	effectsHandler.RegisterRuleEffects(rulesGroup, ruleGuard)
	effectsGroup := server.API().Group("/effects")
	effectsGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	effectsHandler.Register(effectsGroup, ruleGuard)

	// The effector actions agents registered, for the rule builder: rule:read.
	effectorActionsGroup := server.API().Group("/effector-actions")
	effectorActionsGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	NewEffectorActionsHandler(logger, db, config).Register(effectorActionsGroup, ruleGuard)

	// Agent routes are guarded per route (R40): list/get need agent:read, writes and keys stay
	// admin:manage. The builtin PDP still requires the admin check for users on agent:*.
	agentHandler := NewAgentHandler(logger, db).WithRulesLifecycle(services.RulesLifecycle)
	agentsGroup := server.API().Group("/admin/agents")
	agentsGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	agentHandler.Register(agentsGroup, agentGuard.Read(), pep.Authorize(authz.ResourceAdmin, authz.ActionManage))

	// An agent's effector side: agent:read to view, admin:manage to change.
	effectorAdminGroup := server.API().Group("/admin/agents")
	effectorAdminGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	NewEffectorAdminHandler(logger, effectorSvc).Register(effectorAdminGroup, agentGuard.Read(), pep.Authorize(authz.ResourceAdmin, authz.ActionManage))

	// Admin agent-configuration routes, on their own group object so they inherit no group
	// guard (same prefix; precedent /admin/users).
	agentConfigHandler := NewAgentConfigHandler(logger, db, agentCfgSvc, pdp)
	agentConfigGroup := server.API().Group("/admin/agents")
	agentConfigGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	agentConfigHandler.Register(agentConfigGroup, agentGuard)

	// Agent-facing configuration sync: agent JWT only (strict — it ignores
	// StrictDisablePublicAgentEndpoints) and agent:sync.
	agentConfigSyncHandler := NewAgentConfigSyncHandler(logger, agentCfgSvc)
	agentConfigSyncHandler.Register(
		server.API().Group("/agent"),
		middleware.AgentJWTMiddleware(db, config.JWTPublicKey),
		agentGuard.Do(authz.ActionSync),
	)
	// Agent-facing effector routes: agent JWT only (strict) and agent:sync, like config sync.
	NewEffectorAgentHandler(logger, effectorSvc).Register(
		server.API().Group("/agent"),
		middleware.AgentJWTMiddleware(db, config.JWTPublicKey),
		agentGuard.Do(authz.ActionSync),
	)

	userHandler := NewUserHandler(logger, db)

	adminGroup := server.API().Group("/admin/users")
	adminGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	adminGroup.Use(pep.Authorize(authz.ResourceAdmin, authz.ActionManage))
	userHandler.Register(adminGroup)

	userGuard := pep.For(authz.ResourceUser)
	selfGroup := server.API().Group("/users/me")
	selfGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	userHandler.RegisterSelfRoutes(selfGroup, userGuard)

	userGroup := server.API().Group("/users")
	userGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	userHandler.RegisterPublicRoutes(userGroup, userGuard)

	groupsHandler := NewGroupsHandler(logger, db)
	groupsGroup := server.API().Group("/admin/groups")
	groupsGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	groupsGroup.Use(pep.Authorize(authz.ResourceAdmin, authz.ActionManage))
	groupsHandler.Register(groupsGroup)

	// System-level role assignments (BCH-1333). Gated on the role-assignment resource (like the
	// workflow role-assignment handler), not the admin umbrella, so the manifest's role-assignment
	// grants govern it. The effective-role reads hang off the existing admin user/group trees.
	roleAssignmentsHandler := NewRoleAssignmentsHandler(logger, db)
	roleAssignmentsGuard := pep.For(authz.ResourceRoleAssignment)

	roleAssignmentsGroup := server.API().Group("/admin/role-assignments")
	roleAssignmentsGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	roleAssignmentsHandler.Register(roleAssignmentsGroup, roleAssignmentsGuard)

	adminUserRolesGroup := server.API().Group("/admin/users")
	adminUserRolesGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	roleAssignmentsHandler.RegisterUserRoles(adminUserRolesGroup, roleAssignmentsGuard)

	adminGroupRolesGroup := server.API().Group("/admin/groups")
	adminGroupRolesGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	roleAssignmentsHandler.RegisterGroupRoles(adminGroupRolesGroup, roleAssignmentsGuard)

	notificationsHandler := NewNotificationsHandler(logger, db, config, services.NotificationWorkerEnqueuer)
	notificationsPublicGroup := server.API().Group("/notifications")
	notificationsPublicGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	notificationsHandler.RegisterPublic(notificationsPublicGroup, pep.For(authz.ResourceNotification))

	notificationsGroup := server.API().Group("/admin/notifications")
	notificationsGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
	notificationsGroup.Use(pep.Authorize(authz.ResourceAdmin, authz.ActionManage))
	notificationsHandler.Register(notificationsGroup)

	// Digest handler (admin only)
	if services.DigestService != nil {
		digestHandler := NewDigestHandler(services.DigestService, logger)
		digestGroup := server.API().Group("/admin/digest")
		digestGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))
		digestGroup.Use(pep.Authorize(authz.ResourceAdmin, authz.ActionManage))
		digestHandler.Register(digestGroup)
	}

	// Register workflow handlers
	registerWorkflowHandlers(server, logger, db, config, pep, services, services.WorkflowManager, services.NotificationEnqueuer, services.DAGExecutor)
}

// registerWorkflowHandlers registers all workflow-related HTTP handlers with authentication
func registerWorkflowHandlers(server *api.Server, logger *zap.SugaredLogger, db *gorm.DB, config *config.Config, pep *middleware.PEP, services *APIServices, workflowManager *workflow.Manager, notificationEnqueuer workflow.NotificationEnqueuer, dagExecutor *workflow.DAGExecutor) {
	// Create workflow group with authentication middleware
	workflowGroup := server.API().Group("/workflows")
	workflowGroup.Use(middleware.JWTMiddleware(config.JWTPublicKey))

	// Basic workflow handlers (no manager dependency)
	workflowDefinitionHandler := workflows.NewWorkflowDefinitionHandler(logger, db)
	workflowDefinitionHandler.Register(workflowGroup.Group("/definitions"), pep.For(authz.ResourceWorkflowDefinition))

	workflowImportHandler := workflows.NewWorkflowImportHandler(logger, db)
	// Bulk workflow import stays admin-gated (was RequireAdminGroups) — map to admin/manage so
	// builtin behavior is unchanged and cedar gates it on the admin role rather than import.
	workflowGroup.POST(
		"/import",
		workflowImportHandler.Import,
		pep.Authorize(authz.ResourceAdmin, authz.ActionManage),
		echomiddleware.BodyLimit(workflows.WorkflowImportBodyLimit),
	)

	workflowStepDefinitionHandler := workflows.NewWorkflowStepDefinitionHandler(logger, db)
	workflowStepDefinitionHandler.Register(workflowGroup.Group("/steps"), pep.For(authz.ResourceWorkflowStepDefinition))

	workflowInstanceHandler := workflows.NewWorkflowInstanceHandler(logger, db)
	workflowInstanceHandler.Register(workflowGroup.Group("/instances"), pep.For(authz.ResourceWorkflowInstance))

	controlRelationshipHandler := workflows.NewControlRelationshipHandler(logger, db)
	controlRelationshipHandler.Register(workflowGroup.Group("/control-relationships"), pep.For(authz.ResourceControlRelationship))

	roleAssignmentHandler := workflows.NewRoleAssignmentHandler(logger, db)
	roleAssignmentHandler.Register(workflowGroup.Group("/role-assignments"), pep.For(authz.ResourceRoleAssignment))

	// Handlers that require workflow manager
	if workflowManager != nil {
		registerWorkflowExecutionHandlers(workflowGroup, logger, db, config, pep, services.EvidenceService, workflowManager, notificationEnqueuer, dagExecutor)
	}
}

// registerWorkflowExecutionHandlers registers execution-related handlers that require the workflow manager
func registerWorkflowExecutionHandlers(workflowGroup *echo.Group, logger *zap.SugaredLogger, db *gorm.DB, config *config.Config, pep *middleware.PEP, evidenceService *evidencesvc.EvidenceService, workflowManager *workflow.Manager, notificationEnqueuer workflow.NotificationEnqueuer, dagExecutor *workflow.DAGExecutor) {
	roleAssignmentService := workflowsvc.NewRoleAssignmentService(db)
	stepExecService := workflowsvc.NewStepExecutionService(db, nil)
	assignmentService := workflow.NewAssignmentService(roleAssignmentService, stepExecService, db, logger, notificationEnqueuer)

	// Workflow execution handler
	workflowExecutionHandler := workflows.NewWorkflowExecutionHandler(logger, db, workflowManager, assignmentService)
	workflowExecutionHandler.Register(workflowGroup.Group("/executions"), pep.For(authz.ResourceWorkflowExecution))

	// Step execution handler with transition service
	transitionService := createStepTransitionService(db, logger, config, evidenceService, notificationEnqueuer, dagExecutor)
	stepExecutionHandler := workflows.NewStepExecutionHandler(logger, db, transitionService, assignmentService)
	stepExecutionHandler.Register(workflowGroup.Group("/step-executions"), pep.For(authz.ResourceStepExecution))
}

// createStepTransitionService creates and configures the step transition service with all dependencies
func createStepTransitionService(db *gorm.DB, logger *zap.SugaredLogger, config *config.Config, evidenceService *evidencesvc.EvidenceService, notificationEnqueuer workflow.NotificationEnqueuer, executor *workflow.DAGExecutor) *workflow.StepTransitionService {
	// Create services needed for step transition
	stepExecService := workflowsvc.NewStepExecutionService(db, nil)
	stepDefService := workflowsvc.NewWorkflowStepDefinitionService(db)
	workflowExecService := workflowsvc.NewWorkflowExecutionService(db)
	workflowInstanceService := workflowsvc.NewWorkflowInstanceService(db)
	workflowDefinitionService := workflowsvc.NewWorkflowDefinitionService(db)
	roleAssignmentService := workflowsvc.NewRoleAssignmentService(db)

	// Create assignment service
	assignmentService := workflow.NewAssignmentService(roleAssignmentService, stepExecService, db, logger, notificationEnqueuer)

	// Create evidence integration for step evidence storage. Its writes feed the effector rule
	// engine like the worker's (a subject-changed outbox row per write), so a step moved over
	// HTTP doesn't leave rules evaluating the stream's previous evidence.
	evidenceIntegration := workflow.NewEvidenceIntegration(db, logger).WithDomainEvents(config.EffectorDomainEvents())
	if evidenceService == nil {
		var opts []evidencesvc.EvidenceServiceOption
		if config.EffectorDomainEvents() {
			opts = append(opts, evidencesvc.WithDomainEvents())
		}
		evidenceService = evidencesvc.NewEvidenceService(db, logger, config, nil, opts...)
	}

	// Set evidence creator on services
	stepExecService.SetEvidenceCreator(evidenceIntegration)
	workflowExecService.SetEvidenceCreator(evidenceIntegration)

	// Use the shared executor from the worker service when available so that there is exactly
	// one DAGExecutor instance (consistent logger, notifications, and evidence integration).
	// Fall back to constructing a local executor when the worker is disabled (executor == nil).
	if executor == nil {
		executor = workflow.NewDAGExecutor(
			stepExecService,
			workflowExecService,
			stepDefService,
			assignmentService,
			log.Default(),
			notificationEnqueuer,
		)
	}

	// Create and return step transition service
	return workflow.NewStepTransitionService(
		stepExecService,
		stepDefService,
		workflowExecService,
		roleAssignmentService,
		workflowInstanceService,
		workflowDefinitionService,
		executor,
		db,
		evidenceService,
		evidenceIntegration,
	)
}
