package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/compliance-framework/api/internal/authz"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type erroringPDP struct{}

func (erroringPDP) Evaluate(context.Context, authz.Subject, string, authz.Resource, map[string]any) (authz.Decision, error) {
	return authz.Decision{Allow: true}, errors.New("decision engine unreachable")
}

func (erroringPDP) Evaluations(context.Context, []authz.EvalRequest) ([]authz.Decision, error) {
	return nil, errors.New("decision engine unreachable")
}

// Saving a rule needs type-level read on its source; the check fails closed when the PDP
// errors or there is none. It runs before anything touches the database.
func TestCreateRuleSourceReadFailsClosed(t *testing.T) {
	for name, pdp := range map[string]authz.PDP{"pdp error": erroringPDP{}, "no pdp": nil} {
		t.Run(name, func(t *testing.T) {
			h, err := NewRulesHandler(zap.NewNop().Sugar(), nil, nil, pdp, nil)
			require.NoError(t, err)
			body, err := json.Marshal(map[string]any{
				"name":    "failing evidence",
				"trigger": map[string]any{"source": "evidence", "when": `subject.status == "not-satisfied"`},
			})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/api/rules", bytes.NewReader(body))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			require.NoError(t, h.Create(echo.New().NewContext(req, rec)))
			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "evidence:read")
		})
	}
}
