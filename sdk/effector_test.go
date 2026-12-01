package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// effectDocJSON is the effect document from docs/effectors/wire-interface.md.
const effectDocJSON = `{
  "id": "eff_7f3c",
  "generation": 42,
  "transition": "activated",
  "state": "active",
  "active-since": "2026-11-30T09:12:00Z",
  "rule": { "id": "rul_19a2", "name": "Repos keep branch protection", "kind": "state" },
  "action": { "rule-action-id": "act_55d1", "effector-action": "apply-branch-baseline", "effect": "remediate-apply" },
  "target": { "identity": "github-repo:github.com/acme/repo-1", "scheme": "github-repo", "value": "github.com/acme/repo-1" },
  "trigger": {
    "source": "evidence",
    "subjects": [{
      "id": "4d1a", "title": "Branch protection on main",
      "matched-since": "2026-11-30T08:40:00Z", "entered-at": "2026-11-30T09:12:00Z",
      "url": "https://ccf.acme/evidence/4d1a",
      "document": { "status": "not-satisfied", "labels": { "team": "platform" } }
    }],
    "changes": { "entered": ["4d1a"], "left": [] },
    "event": null
  },
  "exceptions": [],
  "applied": {
    "generation": 41, "status": "applied",
    "links": [{ "rel": "settings", "href": "https://github.com/acme/repo-1/settings/branches", "title": "Branch protection" }],
    "refs": { "changed-fields": ["required-reviews"] }
  },
  "links": { "ui": "https://ccf.acme/rules/rul_19a2/effects/eff_7f3c" }
}`

type recordedRequest struct {
	method, path, query, auth, protocol string
	body                                []byte
}

func effectorServer(t *testing.T, fn func(w http.ResponseWriter, r *http.Request)) (*agentConfigTestServer, *[]recordedRequest) {
	t.Helper()
	var reqs []recordedRequest
	srv := newAgentConfigTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reqs = append(reqs, recordedRequest{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery,
			auth: r.Header.Get("Authorization"), protocol: r.Header.Get(types.EffectorProtocolHeader), body: body,
		})
		fn(w, r)
	})
	return srv, &reqs
}

func TestEffectorRegister(t *testing.T) {
	instanceID := uuid.MustParse("6f1c0d1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f")
	srv, reqs := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data": {"revision": 3, "delivery-keys": [{"kid": "ab12", "alg": "Ed25519", "public-key": "AAAA", "status": "current"}]}}`)
	})
	reg := types.EffectorRegistration{
		Version: "1.9.0",
		BaseURL: "https://agent-platform.acme.internal",
		Plugins: []types.EffectorPlugin{{Name: "slack", Version: "1.0.0", Digest: "sha256:41ab"}},
		Actions: []types.EffectorAction{{
			Name: "notify-platform", Plugin: "slack", Effect: "notify", RuleKinds: []string{"state", "event"},
			Targets:       types.EffectorActionTargets{Include: []string{"slack-channel:#platform"}, Exclude: []string{}},
			TargetSchemes: []types.EffectorTargetScheme{{Name: "slack-channel", ValuePattern: "^#[a-z0-9_-]+$"}},
			OnClear:       "resolve", PublishTargets: true, Observations: []types.EffectorObservationType{},
		}},
	}
	res, err := srv.client(true).Effector.Register(context.Background(), instanceID, reg)
	require.NoError(t, err)
	assert.Equal(t, int64(3), res.Revision)
	assert.Equal(t, []types.DeliveryKey{{Kid: "ab12", Alg: "Ed25519", PublicKey: "AAAA", Status: "current"}}, res.DeliveryKeys)

	require.Len(t, *reqs, 1)
	got := (*reqs)[0]
	assert.Equal(t, http.MethodPut, got.method)
	assert.Equal(t, "/api/agent/instances/6f1c0d1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f/effector", got.path)
	assert.Equal(t, "1", got.protocol)
	assert.Equal(t, "bearer token-1", strings.ToLower(got.auth))
	// kebab-case body, as in wire-interface.md.
	var body map[string]any
	require.NoError(t, json.Unmarshal(got.body, &body))
	assert.Equal(t, "https://agent-platform.acme.internal", body["base-url"])
	action := body["actions"].([]any)[0].(map[string]any)
	for _, k := range []string{"rule-kinds", "target-schemes", "on-clear", "publish-targets", "supports-exceptions"} {
		assert.Contains(t, action, k)
	}
	assert.Equal(t, "^#[a-z0-9_-]+$", action["target-schemes"].([]any)[0].(map[string]any)["value-pattern"])
	assert.NotContains(t, action, "config")
}

func TestEffectorRegisterErrors(t *testing.T) {
	srv, _ := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"errors": {"body": "base-url differs"}}`)
	})
	_, err := srv.client(true).Effector.Register(context.Background(), uuid.New(), types.EffectorRegistration{})
	var apiErr *APIStatusError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
	assert.Contains(t, apiErr.Body, "base-url differs")

	// No agent credentials: no request.
	_, err = srv.client(false).Effector.Register(context.Background(), uuid.New(), types.EffectorRegistration{})
	assert.ErrorIs(t, err, ErrEffectorAuthRequired)
	assert.Equal(t, int32(1), srv.requests.Load())
}

func TestEffectorListEffectsPages(t *testing.T) {
	srv, reqs := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = io.WriteString(w, `{"data": [`+effectDocJSON+`], "meta": {"next-cursor": "c2"}}`)
		case "c2":
			_, _ = io.WriteString(w, `{"data": [{"id": "eff_2", "generation": 1, "state": "inactive", "transition": "cleared"}]}`)
		}
	})
	c := srv.client(true)

	page, err := c.Effector.ListEffects(context.Background(), types.EffectListOptions{Plugin: "slack", State: "active"})
	require.NoError(t, err)
	assert.Equal(t, "c2", page.NextCursor)
	require.Len(t, page.Effects, 1)
	eff := page.Effects[0]
	assert.Equal(t, "eff_7f3c", eff.ID)
	assert.Equal(t, int64(42), eff.Generation)
	assert.Equal(t, time.Date(2026, 11, 30, 9, 12, 0, 0, time.UTC), *eff.ActiveSince)
	assert.Equal(t, "apply-branch-baseline", eff.Action.EffectorAction)
	assert.Equal(t, "github-repo", eff.Target.Scheme)
	require.Len(t, eff.Trigger.Subjects, 1)
	assert.JSONEq(t, `{"status": "not-satisfied", "labels": {"team": "platform"}}`, string(eff.Trigger.Subjects[0].Document))
	assert.Equal(t, []string{"4d1a"}, eff.Trigger.Changes.Entered)
	assert.Nil(t, eff.Trigger.Event)
	require.NotNil(t, eff.Applied)
	assert.Equal(t, "settings", eff.Applied.Links[0].Rel)
	assert.Equal(t, []any{"required-reviews"}, eff.Applied.Refs["changed-fields"])
	assert.Equal(t, "https://ccf.acme/rules/rul_19a2/effects/eff_7f3c", eff.Links["ui"])

	first := (*reqs)[0]
	assert.Equal(t, "/api/agent/effects", first.path)
	assert.Equal(t, "plugin=slack&state=active", first.query)
	assert.Equal(t, "1", first.protocol)

	all, err := c.Effector.ListAllEffects(context.Background(), "", "")
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Equal(t, "eff_2", all[1].ID)
	assert.Equal(t, "cursor=c2", (*reqs)[len(*reqs)-1].query)
}

func TestEffectorListAllEffectsRepeatedCursor(t *testing.T) {
	srv, _ := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data": [], "meta": {"next-cursor": "same"}}`)
	})
	_, err := srv.client(true).Effector.ListAllEffects(context.Background(), "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "repeated cursor")
}

func TestEffectorListEffectsEmptyAndErrors(t *testing.T) {
	status := http.StatusOK
	body := `{"data": []}`
	srv, _ := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
	page, err := srv.client(true).Effector.ListEffects(context.Background(), types.EffectListOptions{})
	require.NoError(t, err)
	assert.Empty(t, page.Effects)
	assert.NotNil(t, page.Effects)
	assert.Empty(t, page.NextCursor)

	body = `{"nope": 1}`
	_, err = srv.client(true).Effector.ListEffects(context.Background(), types.EffectListOptions{})
	assert.ErrorContains(t, err, "missing data")

	status, body = http.StatusForbidden, "disabled"
	_, err = srv.client(true).Effector.ListEffects(context.Background(), types.EffectListOptions{})
	var apiErr *APIStatusError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusForbidden, apiErr.StatusCode)
}

func TestEffectorGetEffect(t *testing.T) {
	srv, reqs := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/missing") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"data": `+effectDocJSON+`}`)
	})
	c := srv.client(true)
	eff, err := c.Effector.GetEffect(context.Background(), "eff_7f3c")
	require.NoError(t, err)
	assert.Equal(t, "eff_7f3c", eff.ID)
	assert.Equal(t, http.MethodGet, (*reqs)[0].method)
	assert.Equal(t, "/api/agent/effects/eff_7f3c", (*reqs)[0].path)

	_, err = c.Effector.GetEffect(context.Background(), "missing")
	assert.ErrorIs(t, err, ErrEffectNotFound)
	var apiErr *APIStatusError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
}

func TestEffectorReportStatus(t *testing.T) {
	status := http.StatusNoContent
	srv, reqs := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	})
	c := srv.client(true)
	observed := time.Date(2026, 11, 30, 9, 12, 4, 0, time.UTC)

	err := c.Effector.ReportStatus(context.Background(), "eff_7f3c", types.EffectStatusReport{
		Generation: 42, Status: types.EffectStatusWaiting, Message: "PR opened",
		Links:      []types.EffectLink{{Rel: "pull-request", Href: "https://github.com/acme/infra/pull/91", Title: "PR"}},
		Refs:       map[string]any{"pr-number": 91, "old": nil},
		ObservedAt: observed,
	})
	require.NoError(t, err)
	got := (*reqs)[0]
	assert.Equal(t, http.MethodPut, got.method)
	assert.Equal(t, "/api/agent/effects/eff_7f3c/status", got.path)
	assert.Equal(t, "1", got.protocol)
	assert.JSONEq(t, `{
		"generation": 42, "status": "waiting", "message": "PR opened",
		"links": [{"rel": "pull-request", "href": "https://github.com/acme/infra/pull/91", "title": "PR"}],
		"refs": {"pr-number": 91, "old": null},
		"observed-at": "2026-11-30T09:12:04Z"
	}`, string(got.body))

	// nil links and refs are omitted (kept by the API); empty links clear them.
	require.NoError(t, c.Effector.ReportStatus(context.Background(), "eff_7f3c", types.EffectStatusReport{Generation: 43, Status: "in-progress", ObservedAt: observed}))
	assert.JSONEq(t, `{"generation": 43, "status": "in-progress", "observed-at": "2026-11-30T09:12:04Z"}`, string((*reqs)[1].body))
	require.NoError(t, c.Effector.ReportStatus(context.Background(), "eff_7f3c", types.EffectStatusReport{Generation: 43, Status: "applied", Links: []types.EffectLink{}, ObservedAt: observed}))
	assert.JSONEq(t, `{"generation": 43, "status": "applied", "links": [], "observed-at": "2026-11-30T09:12:04Z"}`, string((*reqs)[2].body))

	status = http.StatusConflict
	err = c.Effector.ReportStatus(context.Background(), "eff_7f3c", types.EffectStatusReport{Generation: 1})
	assert.ErrorIs(t, err, ErrEffectGenerationConflict)

	status = http.StatusNotFound
	err = c.Effector.ReportStatus(context.Background(), "eff_7f3c", types.EffectStatusReport{Generation: 1})
	assert.ErrorIs(t, err, ErrEffectNotFound)

	status = http.StatusUnprocessableEntity
	err = c.Effector.ReportStatus(context.Background(), "eff_7f3c", types.EffectStatusReport{Generation: 1})
	var apiErr *APIStatusError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusUnprocessableEntity, apiErr.StatusCode)
	assert.False(t, errors.Is(err, ErrEffectNotFound))

	err = srv.client(false).Effector.ReportStatus(context.Background(), "x", types.EffectStatusReport{})
	assert.ErrorIs(t, err, ErrEffectorAuthRequired)
}

func TestHeartbeatSendEffectorBlock(t *testing.T) {
	srv, reqs := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"effector": {"resync": true, "delivery_keys": [{"kid": "ab12", "alg": "Ed25519", "public_key": "AAAA", "status": "next"}]}}`)
	})
	hb := types.Heartbeat{
		UUID:      uuid.MustParse("6f1c0d1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f"),
		CreatedAt: time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC),
		Effector:  &types.EffectorHeartbeat{RegistrationRevision: 3, HeldDigest: "sha256:abc"},
	}
	res, err := srv.client(true).Heartbeat.Send(context.Background(), hb)
	require.NoError(t, err)
	require.NotNil(t, res.Effector)
	assert.True(t, res.Effector.Resync)
	assert.Equal(t, []types.DeliveryKey{{Kid: "ab12", Alg: "Ed25519", PublicKey: "AAAA", Status: "next"}}, res.Effector.DeliveryKeys)

	got := (*reqs)[0]
	assert.Equal(t, "/api/agent/heartbeat", got.path)
	assert.JSONEq(t, `{
		"uuid": "6f1c0d1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f",
		"created_at": "2026-11-30T09:00:00Z",
		"effector": {"registration_revision": 3, "held_digest": "sha256:abc"}
	}`, string(got.body))
}

func TestHeartbeatSendEmptyBodyAndErrors(t *testing.T) {
	status, body := http.StatusCreated, ""
	srv, reqs := effectorServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
	c := srv.client(false) // anonymous heartbeats still work

	res, err := c.Heartbeat.Send(context.Background(), types.Heartbeat{UUID: uuid.New()})
	require.NoError(t, err)
	assert.Nil(t, res.Effector)
	assert.NotContains(t, string((*reqs)[0].body), "effector", "no effector block unless set")

	body = "{}"
	res, err = c.Heartbeat.Send(context.Background(), types.Heartbeat{UUID: uuid.New()})
	require.NoError(t, err)
	assert.Nil(t, res.Effector)

	body = "not json"
	_, err = c.Heartbeat.Send(context.Background(), types.Heartbeat{UUID: uuid.New()})
	assert.ErrorContains(t, err, "decode heartbeat response")

	status, body = http.StatusBadRequest, "bad"
	_, err = c.Heartbeat.Send(context.Background(), types.Heartbeat{UUID: uuid.New()})
	var apiErr *APIStatusError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
}

func TestEffectorHeartbeatResponseJSONRoundTrip(t *testing.T) {
	in := types.HeartbeatResponse{Effector: &types.EffectorHeartbeatResponse{
		Resync:       false,
		DeliveryKeys: []types.DeliveryKey{{Kid: "k", Alg: "Ed25519", PublicKey: "p", Status: "current"}},
	}}
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	assert.JSONEq(t, `{"effector": {"resync": false, "delivery_keys": [{"kid": "k", "alg": "Ed25519", "public_key": "p", "status": "current"}]}}`, string(raw))
	var out types.HeartbeatResponse
	require.NoError(t, json.Unmarshal(raw, &out))
	assert.Equal(t, in, out)
}

func TestEffectorWebhookDecode(t *testing.T) {
	var verify types.EffectorWebhook
	require.NoError(t, json.Unmarshal([]byte(`{"type": "effector.verify", "agent-id": "5d0c", "challenge": "q8Xc"}`), &verify))
	assert.Equal(t, types.EffectorEventVerify, verify.Type)
	assert.Equal(t, "q8Xc", verify.Challenge)
	assert.Nil(t, verify.Effect)

	var apply types.EffectorWebhook
	require.NoError(t, json.Unmarshal([]byte(`{"type": "effect.apply", "effect": `+effectDocJSON+`}`), &apply))
	require.NotNil(t, apply.Effect)
	assert.Equal(t, types.EffectTransitionActivated, apply.Effect.Transition)
}
