package effector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/service/effects"
	"github.com/compliance-framework/api/internal/service/relational"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Delivery retry policy (wire-interface.md "Responses and retries").
const (
	// DeliveryGiveUpAfter is how long a generation is retried before its applied status
	// becomes unknown.
	DeliveryGiveUpAfter = 24 * time.Hour
	// MaxRetryDelay caps the backoff between attempts.
	MaxRetryDelay = time.Hour
	// NotReadySnooze is how long a delivery waits while the agent's effector isn't ready.
	NotReadySnooze = 30 * time.Second
)

// Next is what the delivery job does after an attempt.
type Next int

const (
	// Done: delivered, superseded, or not retryable. Nothing more to do.
	Done Next = iota
	// Retry: a retryable failure (429, 5xx, timeout); retry with backoff.
	Retry
	// Snooze: the agent's effector isn't ready; try again later without counting an attempt.
	Snooze
)

// Outcome is the result of one delivery attempt.
type Outcome struct {
	Next Next
	// Err explains a Retry.
	Err error
}

// WebhookID is the webhook-id of an effect generation's delivery. It is the same for every
// attempt, so the agent can deduplicate.
func WebhookID(effectID uuid.UUID, generation int64) string {
	return fmt.Sprintf("dlv_%s_%d", strings.ReplaceAll(effectID.String(), "-", ""), generation)
}

// deliverable reports whether deliveries go out to an agent effector in this status. A
// failing effector is still delivered to (a success turns it ready again).
func deliverable(status string) bool {
	return status == effectors.AgentEffectorReady || status == effectors.AgentEffectorFailing
}

// Deliver makes one delivery attempt of an effect generation. attempt is the job's attempt
// number (recorded), createdAt when the generation's job was created (for the 24h limit),
// and lastAttempt whether a retryable failure gives up instead.
func (d *Deliverer) Deliver(ctx context.Context, effectID uuid.UUID, generation int64, attempt int, createdAt time.Time, lastAttempt bool) Outcome {
	db := d.db.WithContext(ctx)
	var effect effectors.Effect
	if err := db.First(&effect, "id = ?", effectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Outcome{Next: Done}
		}
		return Outcome{Next: Retry, Err: fmt.Errorf("load effect: %w", err)}
	}
	if effect.Generation != generation {
		return Outcome{Next: Done} // superseded: a newer generation has its own job
	}
	expired := d.now().Sub(createdAt) >= DeliveryGiveUpAfter

	var agent relational.Agent
	if err := db.First(&agent, "id = ?", effect.AgentID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Outcome{Next: Done} // the agent is gone
		}
		return Outcome{Next: Retry, Err: fmt.Errorf("load agent: %w", err)}
	}
	var ae effectors.AgentEffector
	err := db.First(&ae, "agent_id = ?", effect.AgentID).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return Outcome{Next: Retry, Err: fmt.Errorf("load agent effector: %w", err)}
	}
	if err != nil || ae.BaseURL == "" || !deliverable(ae.Status) {
		if expired {
			d.giveUp(ctx, &effect, "the agent's effector was not ready for 24h")
			return Outcome{Next: Done}
		}
		return Outcome{Next: Snooze}
	}
	if expired {
		d.giveUp(ctx, &effect, "delivery retries ran out after 24h")
		return Outcome{Next: Done}
	}

	hook, _, err := effects.LoadWebhook(ctx, d.db, effectID, d.webBaseURL)
	if err != nil {
		if errors.Is(err, effects.ErrEffectNotFound) {
			return Outcome{Next: Done}
		}
		return Outcome{Next: Retry, Err: fmt.Errorf("build effect document: %w", err)}
	}
	if hook.Effect.Generation != generation {
		return Outcome{Next: Done}
	}
	body, err := json.Marshal(hook)
	if err != nil {
		return Outcome{Next: Retry, Err: fmt.Errorf("encode effect document: %w", err)}
	}

	webhookID := WebhookID(effectID, generation)
	resp, postErr := d.client.Post(ctx, ae.BaseURL, webhookID, body)
	row := effectors.EffectDelivery{EffectID: effectID, Generation: generation, WebhookID: webhookID, Attempt: attempt, At: d.now().UTC()}
	if postErr != nil {
		// A transport error can quote the agent (a certificate's names, say).
		msg := effectors.StorableText(postErr.Error(), maxRecordedResponseBytes)
		row.Error = &msg
	} else {
		code := resp.StatusCode
		row.StatusCode = &code
		if code >= 300 {
			msg := effectors.StorableText(strings.TrimSpace(string(resp.Body)), maxRecordedResponseBytes)
			if msg != "" {
				row.Error = &msg
			}
		}
	}
	if err := db.Create(&row).Error; err != nil {
		d.logger.Warnw("Failed to record an effect delivery", "effect_id", effectID, "generation", generation, "error", err)
	}

	log := d.logger.With("effect_id", effectID, "generation", generation, "agent_id", effect.AgentID, "attempt", attempt)
	if postErr != nil {
		return d.retryOrGiveUp(ctx, &effect, lastAttempt, fmt.Errorf("deliver effect: %w", postErr))
	}
	switch code := resp.StatusCode; {
	case code >= 200 && code < 300, code == http.StatusConflict:
		// Delivered; a 409 means the agent already holds a newer generation.
		d.setAgentStatus(ctx, effect.AgentID, effectors.AgentEffectorFailing, effectors.AgentEffectorReady)
		if effect.UndeliveredGeneration != nil {
			d.clearUndelivered(ctx, effectID, generation)
		}
		return Outcome{Next: Done}
	case code == http.StatusGone:
		// The agent doesn't have the effector action: the rule action is degraded. Nothing
		// re-sends the generation when the action is registered again, so it's recorded too,
		// for a person to re-send.
		reason := refusalReason(code, resp.Body)
		log.Warnw("The agent doesn't have the effector action; the rule action is degraded", "effector_action", effect.EffectorAction, "reason", reason)
		if err := db.Model(&effectors.RuleAction{}).Where("id = ?", effect.RuleActionID).
			Update("status", effectors.RuleActionStatusDegraded).Error; err != nil {
			log.Warnw("Failed to mark the rule action degraded", "error", err)
		}
		d.recordUndelivered(ctx, &effect, reason)
		return Outcome{Next: Done}
	case code == http.StatusUnauthorized, code == http.StatusMisdirectedRequest:
		// The agent can't take any delivery: no key it holds verifies the signature (401), or
		// the URL reaches another agent (421 wrong-recipient). The generation is recorded and
		// the agent turns failing; its next successful delivery turns it ready.
		reason := refusalReason(code, resp.Body)
		log.Errorw("The agent can't take deliveries; not retried", "status", code, "reason", reason)
		d.recordUndelivered(ctx, &effect, reason)
		d.setAgentStatus(ctx, effect.AgentID, effectors.AgentEffectorReady, effectors.AgentEffectorFailing)
		return Outcome{Next: Done}
	case code == http.StatusForbidden:
		// The agent refused this target (target-not-allowed, target-value-invalid): a problem
		// of the rule action, not of the agent, which keeps taking other deliveries.
		reason := rejectionReason(resp.Body)
		log.Warnw("The agent refused a delivery's target; not retried", "status", code, "reason", reason, "target", effect.TargetIdentity)
		d.recordTargetRejected(ctx, &effect, reason)
		return Outcome{Next: Done}
	case code == http.StatusTooManyRequests, code >= 500:
		return d.retryOrGiveUp(ctx, &effect, lastAttempt, fmt.Errorf("deliver effect: agent answered %d", code))
	case permanentRefusal(code):
		// The agent can't take this delivery (its body or its headers), and a retry sends the
		// same: record it as undelivered, like a give-up, for people to see and re-send. The
		// agent's status doesn't change: it answered, and takes other deliveries.
		reason := refusalReason(code, resp.Body)
		log.Warnw("The agent refused a delivery; not retried", "status", code, "reason", reason)
		d.recordUndelivered(ctx, &effect, reason)
		return Outcome{Next: Done}
	default:
		// Any other answer (a redirect, 404, 405, another 4xx) ends the delivery too: record
		// it, for a person to see and re-send. The agent's status doesn't change.
		reason := refusalReason(code, resp.Body)
		log.Errorw("The agent rejected a delivery; not retried", "status", code, "reason", reason)
		d.recordUndelivered(ctx, &effect, reason)
		return Outcome{Next: Done}
	}
}

// permanentRefusal reports whether an agent's answer refuses a delivery for good: a body it
// can't take (400 malformed, 413 too large, 422 unknown event type) or headers it can't
// (431). Retrying sends the same delivery, so it's recorded as undelivered instead.
func permanentRefusal(code int) bool {
	switch code {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity,
		http.StatusRequestHeaderFieldsTooLarge:
		return true
	}
	return false
}

// refusalReason is the undelivered reason of a delivery the agent answered without taking it:
// its status and its answer, the error code and message of its rejection body, else the
// trimmed body, else the status text.
func refusalReason(code int, body []byte) string {
	answer := http.StatusText(code)
	if errCode, message := agentRejection(body); errCode != "" {
		answer = errCode
		if message != "" {
			answer += ": " + message
		}
	} else if trimmed := strings.TrimSpace(string(body)); trimmed != "" {
		answer = trimmed
	}
	return fmt.Sprintf("the agent refused the delivery (%d, not retried): %s", code, answer)
}

// rejectionReason is the `error` code of an agent's rejection body, or the trimmed body.
func rejectionReason(body []byte) string {
	if errCode, _ := agentRejection(body); errCode != "" {
		return effectors.StorableText(errCode, 200)
	}
	msg := effectors.StorableText(strings.TrimSpace(string(body)), 200)
	if msg == "" {
		msg = "forbidden"
	}
	return msg
}

// agentRejection decodes an agent's rejection body, {"error", "message"}: the error code is ""
// when the body isn't one.
func agentRejection(body []byte) (errCode, message string) {
	var rejection struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &rejection) != nil {
		return "", ""
	}
	return rejection.Error, rejection.Message
}

// recordTargetRejected records the agent's refusal of an effect's target as an error of the
// rule action, for each subject the effect acts for (none: the effect itself).
func (d *Deliverer) recordTargetRejected(ctx context.Context, effect *effectors.Effect, reason string) {
	db := d.db.WithContext(ctx)
	var subjects []uuid.UUID
	if err := db.Model(&effectors.EffectSubject{}).Where("effect_id = ? AND entered_at IS NOT NULL", effect.ID).
		Order("subject_id").Pluck("subject_id", &subjects).Error; err != nil {
		d.logger.Warnw("Failed to load the effect's subjects", "effect_id", effect.ID, "error", err)
	}
	if len(subjects) == 0 {
		subjects = []uuid.UUID{effect.ID}
	}
	err := fmt.Errorf("the agent refused target %s: %s", effect.TargetIdentity, reason)
	for _, subjectID := range subjects {
		if recErr := rules.RecordError(db, effect.RuleID, &effect.RuleActionID, subjectID, effect.TargetIdentity, err, d.now()); recErr != nil {
			d.logger.Warnw("Failed to record a refused target", "effect_id", effect.ID, "error", recErr)
		}
	}
}

func (d *Deliverer) retryOrGiveUp(ctx context.Context, effect *effectors.Effect, lastAttempt bool, err error) Outcome {
	if lastAttempt {
		d.giveUp(ctx, effect, err.Error())
		return Outcome{Next: Done}
	}
	return Outcome{Next: Retry, Err: err}
}

// giveUp records that a generation couldn't be delivered (recordUndelivered) and that the
// agent's effector is failing.
func (d *Deliverer) giveUp(ctx context.Context, effect *effectors.Effect, reason string) {
	d.logger.Warnw("Giving up delivering an effect generation", "effect_id", effect.ID, "generation", effect.Generation, "reason", reason)
	d.recordUndelivered(ctx, effect, reason)
	d.setAgentStatus(ctx, effect.AgentID, effectors.AgentEffectorReady, effectors.AgentEffectorFailing)
}

// recordUndelivered records that a generation couldn't be delivered: the effect's undelivered
// generation, when and why, shown as "delivery failed". It leaves the applied report alone:
// the agent never accepted the generation, and an agent applies a fetched effect only when
// its applied generation is older than its generation. The agent applies this one when it
// next fetches its effects (at its next start), or when a person re-sends it.
func (d *Deliverer) recordUndelivered(ctx context.Context, effect *effectors.Effect, reason string) {
	now := d.now().UTC()
	reason = effectors.StorableText(reason, maxRecordedResponseBytes)
	err := d.db.WithContext(ctx).Model(&effectors.Effect{}).
		Where("id = ? AND generation = ? AND (applied_generation IS NULL OR applied_generation < ?)", effect.ID, effect.Generation, effect.Generation).
		Updates(map[string]any{
			"undelivered_generation": effect.Generation, "undelivered_at": now, "undelivered_reason": reason,
		}).Error
	if err != nil {
		d.logger.Warnw("Failed to record an undelivered effect", "effect_id", effect.ID, "error", err)
	}
}

// clearUndelivered forgets a given-up generation once a delivery of it or of a later one
// succeeded.
func (d *Deliverer) clearUndelivered(ctx context.Context, effectID uuid.UUID, generation int64) {
	if err := d.db.WithContext(ctx).Model(&effectors.Effect{}).
		Where("id = ? AND undelivered_generation <= ?", effectID, generation).
		Updates(map[string]any{"undelivered_generation": nil, "undelivered_at": nil, "undelivered_reason": nil}).Error; err != nil {
		d.logger.Warnw("Failed to clear an undelivered generation", "effect_id", effectID, "error", err)
	}
}

// setAgentStatus moves an agent's effector from one status to another (no-op otherwise).
func (d *Deliverer) setAgentStatus(ctx context.Context, agentID uuid.UUID, from, to string) {
	if err := d.db.WithContext(ctx).Model(&effectors.AgentEffector{}).
		Where("agent_id = ? AND status = ?", agentID, from).
		Updates(map[string]any{"status": to, "updated_at": d.now().UTC()}).Error; err != nil {
		d.logger.Warnw("Failed to update the agent's effector status", "agent_id", agentID, "error", err)
	}
}

// maxRecordedResponseBytes bounds the response body recorded with a failed delivery.
const maxRecordedResponseBytes = 1024
