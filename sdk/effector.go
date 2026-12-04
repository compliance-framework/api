package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
)

// maxEffectorResponseBytes bounds a decoded effector or heartbeat response body.
const maxEffectorResponseBytes = 32 << 20

var (
	// ErrEffectorAuthRequired is returned, without making a request, when the client has no
	// agent credentials. Effector routes accept agent JWTs only.
	ErrEffectorAuthRequired = errors.New("sdk: effector routes require agent credentials")

	// ErrEffectNotFound is returned (wrapping the *APIStatusError) on a 404 from an effect
	// route: the effect doesn't exist or the agent doesn't own it.
	ErrEffectNotFound = errors.New("sdk: effect not found")

	// ErrEffectGenerationConflict is returned (wrapping the *APIStatusError) when a status
	// report is for a generation lower than one already reported (409). Callers drop it.
	ErrEffectGenerationConflict = errors.New("sdk: effect status is for an older generation")
)

// effectorClient calls the agent-facing effector routes (docs/effectors/wire-interface.md).
// Every request carries ccf-effector-protocol: 1. Responses are wrapped as {"data": …}.
type effectorClient struct {
	client *Client
}

func effectorHeaders() http.Header {
	return http.Header{types.EffectorProtocolHeader: []string{types.EffectorProtocolVersion}}
}

func (e *effectorClient) do(ctx context.Context, method, path string, payload any) (*http.Response, error) {
	if !e.client.hasAgentAuth() {
		return nil, ErrEffectorAuthRequired
	}
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, err
		}
	}
	return e.client.doRequestWithHeaders(ctx, method, path, body, effectorHeaders())
}

// decodeData decodes a {"data": …} envelope into out and returns the raw "meta".
func decodeData(resp *http.Response, what string, out any) (json.RawMessage, error) {
	var envelope struct {
		Data json.RawMessage `json:"data"`
		Meta json.RawMessage `json:"meta"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEffectorResponseBytes)).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("sdk: decode %s response: %w", what, err)
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return nil, fmt.Errorf("sdk: %s response missing data", what)
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return nil, fmt.Errorf("sdk: decode %s response: %w", what, err)
	}
	return envelope.Meta, nil
}

// effectError maps a non-2xx effect route response to an error.
func effectError(resp *http.Response) error {
	apiErr := newAPIStatusError(resp)
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrEffectNotFound, apiErr)
	case http.StatusConflict:
		return fmt.Errorf("%w: %w", ErrEffectGenerationConflict, apiErr)
	default:
		return apiErr
	}
}

// Register registers this instance's effector actions
// (PUT /api/agent/instances/<instanceID>/effector) and returns the registration revision and
// the delivery keys. Registration is idempotent. Any non-2xx is an *APIStatusError: 409 when
// the base URL doesn't match the one an admin set (or none is set, or the agent is at its
// instance cap), 422 for an invalid action, 403 when the agent is disabled.
func (e *effectorClient) Register(ctx context.Context, instanceID uuid.UUID, reg types.EffectorRegistration) (*types.EffectorRegistrationResult, error) {
	resp, err := e.do(ctx, http.MethodPut, fmt.Sprintf("/api/agent/instances/%s/effector", instanceID), reg)
	if err != nil {
		return nil, err
	}
	defer closeResponseBody(resp, e.client.config.Logger)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, newAPIStatusError(resp)
	}
	var out types.EffectorRegistrationResult
	if _, err := decodeData(resp, "effector registration", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListEffects returns one page of the effects the agent holds (GET /api/agent/effects).
// Pass the previous page's NextCursor as opts.Cursor; NextCursor is empty on the last page.
// The list response is {"data": [effect, …], "meta": {"next-cursor": "…"}}.
func (e *effectorClient) ListEffects(ctx context.Context, opts types.EffectListOptions) (*types.EffectPage, error) {
	q := url.Values{}
	if opts.Plugin != "" {
		q.Set("plugin", opts.Plugin)
	}
	if opts.State != "" {
		q.Set("state", opts.State)
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}
	path := "/api/agent/effects"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	resp, err := e.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer closeResponseBody(resp, e.client.config.Logger)
	if resp.StatusCode != http.StatusOK {
		return nil, newAPIStatusError(resp)
	}
	var effects []types.Effect
	rawMeta, err := decodeData(resp, "effects list", &effects)
	if err != nil {
		return nil, err
	}
	page := &types.EffectPage{Effects: effects}
	if len(rawMeta) > 0 && string(rawMeta) != "null" {
		var meta struct {
			NextCursor string `json:"next-cursor"`
		}
		if err := json.Unmarshal(rawMeta, &meta); err != nil {
			return nil, fmt.Errorf("sdk: decode effects list meta: %w", err)
		}
		page.NextCursor = meta.NextCursor
	}
	if page.Effects == nil {
		page.Effects = []types.Effect{}
	}
	return page, nil
}

// ListAllEffects pages through every effect the agent holds, matching plugin and state when
// they are non-empty. It fails if the API returns the same cursor twice.
func (e *effectorClient) ListAllEffects(ctx context.Context, plugin, state string) ([]types.Effect, error) {
	var all []types.Effect
	seen := map[string]bool{}
	opts := types.EffectListOptions{Plugin: plugin, State: state}
	for {
		page, err := e.ListEffects(ctx, opts)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Effects...)
		if page.NextCursor == "" {
			return all, nil
		}
		if seen[page.NextCursor] {
			return nil, fmt.Errorf("sdk: effects list repeated cursor %q", page.NextCursor)
		}
		seen[page.NextCursor] = true
		opts.Cursor = page.NextCursor
	}
}

// GetEffect returns one effect at its current generation (GET /api/agent/effects/<id>).
// A 404 yields an error wrapping ErrEffectNotFound.
func (e *effectorClient) GetEffect(ctx context.Context, effectID string) (*types.Effect, error) {
	resp, err := e.do(ctx, http.MethodGet, "/api/agent/effects/"+url.PathEscape(effectID), nil)
	if err != nil {
		return nil, err
	}
	defer closeResponseBody(resp, e.client.config.Logger)
	if resp.StatusCode != http.StatusOK {
		return nil, effectError(resp)
	}
	var out types.Effect
	if _, err := decodeData(resp, "effect", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportStatus reports the applied state of an effect generation
// (PUT /api/agent/effects/<id>/status). Any 2xx returns nil. A 409 (an older generation than
// one already reported) yields an error wrapping ErrEffectGenerationConflict, a 404 one
// wrapping ErrEffectNotFound, anything else an *APIStatusError.
func (e *effectorClient) ReportStatus(ctx context.Context, effectID string, report types.EffectStatusReport) error {
	resp, err := e.do(ctx, http.MethodPut, "/api/agent/effects/"+url.PathEscape(effectID)+"/status", report)
	if err != nil {
		return err
	}
	defer closeResponseBody(resp, e.client.config.Logger)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return effectError(resp)
	}
	return nil
}
