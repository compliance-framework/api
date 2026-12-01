package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/compliance-framework/api/sdk/types"
)

type heartbeatClient struct {
	client *Client
}

func (h *heartbeatClient) Create(ctx context.Context, heartbeat types.Heartbeat) error {
	response, err := h.client.doJSONRequest(ctx, http.MethodPost, "/api/agent/heartbeat", heartbeat)
	if err != nil {
		return err
	}
	closeResponseBody(response, h.client.config.Logger)

	if response.StatusCode != http.StatusCreated {
		return fmt.Errorf("unexpected api response status code: %d", response.StatusCode)
	}

	return nil
}

// Send posts a heartbeat (POST /api/agent/heartbeat) and returns the response body. Use it
// to send the effector block: a 201 with {"effector": {"resync", "delivery_keys"}} answers
// agents that send one. An empty body (older APIs, or no effector block) yields a
// HeartbeatResponse with a nil Effector. Any status other than 201 is an *APIStatusError.
// Create is unchanged for agents that don't need the response.
func (h *heartbeatClient) Send(ctx context.Context, heartbeat types.Heartbeat) (*types.HeartbeatResponse, error) {
	response, err := h.client.doJSONRequest(ctx, http.MethodPost, "/api/agent/heartbeat", heartbeat)
	if err != nil {
		return nil, err
	}
	defer closeResponseBody(response, h.client.config.Logger)

	if response.StatusCode != http.StatusCreated {
		return nil, newAPIStatusError(response)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxEffectorResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("sdk: read heartbeat response: %w", err)
	}
	out := &types.HeartbeatResponse{}
	if len(bytes.TrimSpace(body)) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return nil, fmt.Errorf("sdk: decode heartbeat response: %w", err)
	}
	return out, nil
}
