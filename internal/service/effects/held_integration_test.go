//go:build integration

package effects_test

import (
	"context"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
)

// A cleared effect whose subject matches again before its clear is reported: it turns
// pending (inside for) without a new generation, and the agent, which holds it as inactive,
// then reports the cleared generation applied. That drops it from the held set as the agent
// drops it (wire-interface.md, What the agent holds), and the held digests match; it stays
// dropped if the subject passes again before entering.
func (s *EngineSuite) TestClearedReportWhilePending() {
	ctx := context.Background()
	svc := effector.NewService(s.DB, nil, nil, nil, nil, nil)
	stream := uuid.New()
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	s.at(10 * time.Minute)
	s.tick(aliceTarget)
	e := s.effect(aliceTarget)
	s.Require().Equal(effectors.EffectStateActive, e.State)
	s.Require().Equal(int64(1), e.Generation)

	s.at(15 * time.Minute)
	s.collect(stream, "UALICE", "satisfied")
	s.evaluate(stream)
	e = s.effect(aliceTarget)
	s.Require().Equal(effects.TransitionCleared, e.Transition)
	s.Require().Equal(int64(2), e.Generation)
	s.Require().True(e.Held)

	s.at(16 * time.Minute)
	s.collect(stream, "UALICE", "not-satisfied")
	s.evaluate(stream)
	e = s.effect(aliceTarget)
	s.Require().Equal(effectors.EffectStatePending, e.State)
	s.Require().Equal(int64(2), e.Generation, "no new generation while pending")

	s.Require().NoError(svc.ReportStatus(ctx, *s.agent.ID, e.ID, types.EffectStatusReport{Generation: 2, Status: types.EffectStatusApplied}))
	s.False(s.effect(aliceTarget).Held, "the applied cleared generation is final")
	digest, err := svc.DesiredHeldDigest(ctx, *s.agent.ID)
	s.Require().NoError(err)
	s.Equal(effector.HeldDigest(nil), digest, "the agent dropped it too")

	s.at(20 * time.Minute)
	s.collect(stream, "UALICE", "satisfied")
	s.evaluate(stream)
	e = s.effect(aliceTarget)
	s.Equal(effectors.EffectStateInactive, e.State)
	s.Equal(int64(2), e.Generation)
	s.False(e.Held)
}
