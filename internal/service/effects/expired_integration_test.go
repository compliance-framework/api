//go:build integration

package effects_test

import (
	"context"
	"encoding/json"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

// collectExpiring stores evidence for a stream, ending now and expiring at expires.
func (s *EngineSuite) collectExpiring(stream uuid.UUID, owner, status string, expires time.Time) {
	s.Require().NoError(s.DB.Create(&relational.Evidence{
		UUID: stream, Title: "stream " + owner, Start: s.clock.Add(-time.Second), End: s.clock, Expires: &expires,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: status}),
		Labels: []relational.Labels{{Name: "owner", Value: owner}},
	}).Error)
}

func (s *EngineSuite) actionEffect(actionID uuid.UUID) effectors.Effect {
	var e effectors.Effect
	s.Require().NoError(s.DB.First(&e, "rule_action_id = ?", actionID).Error)
	return e
}

func (s *EngineSuite) expiriesOf(stream uuid.UUID) []time.Time {
	s.sched.mu.Lock()
	defer s.sched.mu.Unlock()
	var out []time.Time
	for _, x := range s.sched.expiries {
		if x.SubjectID == stream {
			s.Equal(effectors.SourceEvidence, x.Source)
			out = append(out, x.At)
		}
	}
	return out
}

// expire runs the subject's rules.evaluate-expiry job now, returning how long it waits.
func (s *EngineSuite) expire(stream uuid.UUID) time.Duration {
	wait, err := s.engine.EvaluateExpiry(context.Background(), effectors.SourceEvidence, stream)
	s.Require().NoError(err)
	return wait
}

// A failing stream whose evidence expires is expired from then on: the evaluation scheduled
// at the expiry clears the failing rule's effect and activates a rule on expired streams; new
// evidence gives the stream back its real status.
func (s *EngineSuite) TestStreamExpires() {
	failing := s.rule.Actions[0].ID
	target := `"slack-user:" + subject.labels["owner"]`
	expiredRule := effectors.Rule{
		Name: "expired streams", Source: effectors.SourceEvidence, Kind: effectors.RuleKindState,
		WhenExpr: `subject.status == "expired" && subject.reported_status == "not-satisfied"`, Enabled: true,
		Actions: []effectors.RuleAction{{AgentID: *s.agent.ID, EffectorAction: "notify-owner", TargetExpr: &target, Status: effectors.RuleActionStatusOK}},
	}
	s.Require().NoError(s.DB.Create(&expiredRule).Error)
	expired := expiredRule.Actions[0].ID
	a := uuid.New()
	expires := s.t0.Add(30 * time.Minute)

	// Failing, expiring in 30 minutes: every evaluation asks for the expiry job (one per
	// subject in River).
	s.collectExpiring(a, "UALICE", "not-satisfied", expires)
	s.evaluate(a)
	s.at(10 * time.Minute)
	s.tick("slack-user:UALICE")
	s.Equal(effectors.EffectStateActive, s.actionEffect(failing).State)
	s.evaluate(a)
	s.Require().Len(s.expiriesOf(a), 2)
	for _, at := range s.expiriesOf(a) {
		s.True(at.Equal(expires), "scheduled at %s", at)
	}

	// Run early, the job evaluates nothing and waits for the expiry.
	s.Equal(20*time.Minute, s.expire(a))
	var none effectors.Effect
	s.Require().Error(s.DB.First(&none, "rule_action_id = ?", expired).Error, "not expired yet: no effect")

	// At the expiry the stream is expired.
	s.at(30 * time.Minute)
	s.Zero(s.expire(a))
	e := s.actionEffect(failing)
	s.Equal(effectors.EffectStateInactive, e.State)
	s.Equal(effects.TransitionCleared, e.Transition)
	c := s.actionEffect(expired)
	s.Equal(effectors.EffectStateActive, c.State)
	s.Equal(effects.TransitionActivated, c.Transition)
	s.Len(s.expiriesOf(a), 2, "expired: nothing more to schedule")

	var match effectors.RuleSubjectMatch
	s.Require().NoError(s.DB.First(&match, "rule_id = ? AND subject_id = ?", expiredRule.ID, a).Error)
	var doc rules.EvidenceSubject
	s.Require().NoError(json.Unmarshal(match.Document, &doc))
	s.Equal(rules.StatusExpired, doc.Status)
	s.Equal("not-satisfied", doc.ReportedStatus)

	// New evidence gives the stream back its real status: the expired effect clears and the
	// failing rule matches again (pending for `for`). Its expiry is asked for.
	s.at(40 * time.Minute)
	s.collectExpiring(a, "UALICE", "not-satisfied", s.t0.Add(2*time.Hour))
	s.evaluate(a)
	s.Equal(effectors.EffectStateInactive, s.actionEffect(expired).State)
	s.Equal(effects.TransitionCleared, s.actionEffect(expired).Transition)
	s.Equal(effectors.EffectStatePending, s.actionEffect(failing).State)
	s.Require().Len(s.expiriesOf(a), 3)
	s.True(s.expiriesOf(a)[2].Equal(s.t0.Add(2 * time.Hour)))

	// A job scheduled for the old expiry that runs now waits for the new one.
	s.Equal(80*time.Minute, s.expire(a))
}

// Evidence that is already expired when it arrives expires the stream at once, and nothing is
// scheduled; a stream without expires never expires, and its expiry job does nothing.
func (s *EngineSuite) TestAlreadyExpiredEvidenceAndNoExpiry() {
	a, b := uuid.New(), uuid.New()
	s.collectExpiring(a, "UALICE", "not-satisfied", s.t0.Add(-time.Minute))
	s.collect(b, "UBOB", "not-satisfied")
	s.evaluate(a)
	s.evaluate(b)
	s.Empty(s.expiriesOf(a))
	s.Empty(s.expiriesOf(b))
	s.Zero(s.expire(b))
	s.Zero(s.expire(uuid.New()), "no evidence")

	var count int64
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Where("subject_id = ?", a).Count(&count).Error)
	s.Zero(count, "expired: the failing rule doesn't match")
	s.Require().NoError(s.DB.Model(&effectors.RuleSubjectMatch{}).Where("subject_id = ?", b).Count(&count).Error)
	s.Equal(int64(1), count, "no expires: the last status holds")
}
