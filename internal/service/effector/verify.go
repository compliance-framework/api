package effector

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// Deliverer sends signed webhooks to agents' base URLs.
type Deliverer struct {
	db         *gorm.DB
	client     *Client
	webBaseURL string
	logger     *zap.SugaredLogger
	now        func() time.Time
}

// NewDeliverer builds a deliverer.
func NewDeliverer(db *gorm.DB, client *Client, webBaseURL string, logger *zap.SugaredLogger) *Deliverer {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &Deliverer{db: db, client: client, webBaseURL: strings.TrimRight(webBaseURL, "/"), logger: logger, now: time.Now}
}

// WithClock sets the clock (tests).
func (d *Deliverer) WithClock(now func() time.Time) *Deliverer {
	d.now = now
	return d
}

// ErrVerifyFailed wraps a failed effector.verify.
var ErrVerifyFailed = errors.New("effector verification failed")

// Verify sends effector.verify to the agent's base URL and, when the agent answers the
// challenge, marks its effector ready with the current kid. It does nothing when no base URL
// is set, or when the effector is already verified with the current key. Any failure is an
// error, for the job to retry.
func (d *Deliverer) Verify(ctx context.Context, agentID uuid.UUID) error {
	db := d.db.WithContext(ctx)
	var ae effectors.AgentEffector
	if err := db.First(&ae, "agent_id = ?", agentID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	kid := d.client.Signer().CurrentKid()
	if ae.BaseURL == "" || ae.Status == effectors.AgentEffectorNotSet {
		return nil
	}
	if ae.Status != effectors.AgentEffectorPendingVerify && ae.VerifiedKid != nil && *ae.VerifiedKid == kid {
		return nil
	}
	challenge, err := randomToken(24)
	if err != nil {
		return err
	}
	id, err := randomToken(12)
	if err != nil {
		return err
	}
	body, err := json.Marshal(types.EffectorWebhook{Type: types.EffectorEventVerify, AgentID: agentID.String(), Challenge: challenge})
	if err != nil {
		return err
	}
	resp, err := d.client.Post(ctx, ae.BaseURL, "vfy_"+id, body)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerifyFailed, err)
	}
	if resp.StatusCode != http.StatusOK {
		// The body is the agent's text: River stores the job's error, and can't store a NUL.
		return fmt.Errorf("%w: agent answered %d: %s", ErrVerifyFailed, resp.StatusCode, effectors.StorableText(strings.TrimSpace(string(resp.Body)), 200))
	}
	var answer struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(resp.Body, &answer); err != nil || answer.Challenge != challenge {
		return fmt.Errorf("%w: the agent did not answer the challenge", ErrVerifyFailed)
	}
	now := d.now().UTC()
	// Only if the base URL is still the one verified.
	res := db.Model(&effectors.AgentEffector{}).Where("agent_id = ? AND base_url = ?", agentID, ae.BaseURL).
		Updates(map[string]any{"status": effectors.AgentEffectorReady, "verified_at": now, "verified_kid": kid, "updated_at": now})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		// An admin changed the base URL meanwhile; the new one gets its own verification.
		return nil
	}
	d.logger.Infow("Verified the agent's effector base URL", "agent_id", agentID, "base_url", ae.BaseURL, "kid", kid)
	return nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
