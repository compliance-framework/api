//go:build integration

package worker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"go.uber.org/zap"
)

type noopArgs struct{}

func (noopArgs) Kind() string { return "test.noop" }

type noopWorker struct {
	river.WorkerDefaults[noopArgs]
}

func (noopWorker) Work(context.Context, *river.Job[noopArgs]) error { return nil }

// An agent answering verification with a NUL in its body: the job's error is stored (River
// keeps errors in jsonb, which rejects a NUL), so the job is retried, and a job completed
// after it isn't stuck behind River's completer retrying the batch.
func (s *EffectorsPipelineSuite) TestAgentTextInAJobErrorIsStorable() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad\x00request"))
	}))
	defer srv.Close()
	agent, err := s.CreateAgent("verify-nul")
	s.Require().NoError(err)
	s.Require().NoError(s.DB.Create(&effectors.AgentEffector{AgentID: *agent.ID, BaseURL: srv.URL, Status: effectors.AgentEffectorPendingVerify}).Error)

	// The effector workers as the worker service registers them.
	cfg := &config.Config{Effector: &config.EffectorConfig{SigningKeyPath: "/loaded-by-the-test", DeliveryTimeout: time.Second}, WebBaseURL: "https://ccf.example"}
	workers := river.NewWorkers()
	river.AddWorker(workers, noopWorker{})
	pool, _ := newTestRiver(s.T(), s.DB, river.NewWorkers())
	_, err = newEffectorRuntime(workers, s.DB, pool, cfg, newTestSigner(s.T()), zap.NewNop().Sugar())
	s.Require().NoError(err)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{
		Queues:            map[string]river.QueueConfig{EffectsQueue: {MaxWorkers: 2}},
		Workers:           workers,
		FetchPollInterval: 50 * time.Millisecond,
		FetchCooldown:     20 * time.Millisecond,
	})
	s.Require().NoError(err)
	s.Require().NoError(client.Start(ctx))
	defer func() {
		stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = client.Stop(stopCtx)
	}()

	verify, err := client.Insert(ctx, effector.VerifyArgs{AgentID: *agent.ID}, &river.InsertOpts{Queue: EffectsQueue, MaxAttempts: 10})
	s.Require().NoError(err)
	var job *rivertype.JobRow
	s.waitFor(ctx, "the verify job's error stored", func() bool {
		job, err = client.JobGet(ctx, verify.Job.ID)
		s.Require().NoError(err)
		return len(job.Errors) > 0
	})
	// To be retried: River makes a retry due within its scheduler interval available at once,
	// scheduled at its time.
	s.Contains([]rivertype.JobState{rivertype.JobStateRetryable, rivertype.JobStateAvailable}, job.State)
	s.Equal("effector verification failed: agent answered 400: badrequest", job.Errors[0].Error)

	noop, err := client.Insert(ctx, noopArgs{}, &river.InsertOpts{Queue: EffectsQueue})
	s.Require().NoError(err)
	s.waitFor(ctx, "an unrelated job completed", func() bool {
		job, err = client.JobGet(ctx, noop.Job.ID)
		s.Require().NoError(err)
		return job.State == rivertype.JobStateCompleted
	})
}
