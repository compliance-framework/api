package effector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

// WebhookPath is where an agent receives deliveries, under its base URL.
const WebhookPath = "/v1/webhook"

// DefaultDeliveryTimeout bounds one delivery (wire-interface.md "Responses and retries").
const DefaultDeliveryTimeout = 10 * time.Second

// maxResponseBytes bounds how much of an agent's response is read.
const maxResponseBytes = 64 << 10

// Response is an agent's answer to a delivery.
type Response struct {
	StatusCode int
	Body       []byte
}

// Client posts signed deliveries to agents.
type Client struct {
	signer *Signer
	http   *http.Client
	now    func() time.Time
}

// NewClient builds a delivery client. timeout <= 0 uses DefaultDeliveryTimeout.
func NewClient(signer *Signer, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = DefaultDeliveryTimeout
	}
	return &Client{
		signer: signer,
		http: &http.Client{
			Timeout: timeout,
			// Deliveries go to the URL the admin set, never elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
	}
}

// WithHTTPClient replaces the HTTP client (tests).
func (c *Client) WithHTTPClient(hc *http.Client) *Client {
	c.http = hc
	return c
}

// Signer is the client's signer.
func (c *Client) Signer() *Signer { return c.signer }

// WebhookURL is {base}/v1/webhook.
func WebhookURL(baseURL string) string {
	return strings.TrimRight(baseURL, "/") + WebhookPath
}

// Post signs body with webhook ID id and posts it to {baseURL}/v1/webhook. A transport
// error (including a timeout) is returned as err with a nil response.
func (c *Client) Post(ctx context.Context, baseURL, id string, body []byte) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, WebhookURL(baseURL), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build delivery request: %w", err)
	}
	req.Header = c.signer.Headers(id, c.now().Unix(), body)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	return &Response{StatusCode: resp.StatusCode, Body: raw}, nil
}

// JobKindVerify is the effector.verify job kind.
const JobKindVerify = "effector.verify"

// VerifyArgs verifies an agent's base URL (effector.verify).
type VerifyArgs struct {
	AgentID uuid.UUID `json:"agent_id"`
}

// Kind implements river.JobArgs.
func (VerifyArgs) Kind() string { return JobKindVerify }
