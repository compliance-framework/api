package rules

import (
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"gorm.io/datatypes"
)

func evidenceWith(state string, expires *time.Time) *relational.Evidence {
	end := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	return &relational.Evidence{
		UUID: uuid.New(), Title: "stream", Start: end.Add(-time.Minute), End: end, Expires: expires,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: state}),
	}
}

// A stream is expired from its latest evidence's expiry on; reported_status keeps what the
// evidence said.
func TestEvidenceSubjectExpiresOnExpiry(t *testing.T) {
	expires := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ev := evidenceWith("not-satisfied", &expires)

	before := buildEvidenceSubject(ev, nil, expires.Add(-time.Second))
	assert.Equal(t, "not-satisfied", before.Status)
	assert.Equal(t, "not-satisfied", before.ReportedStatus)
	assert.False(t, before.Expired(expires.Add(-time.Second)))

	for _, now := range []time.Time{expires, expires.Add(time.Hour)} {
		after := buildEvidenceSubject(ev, nil, now)
		assert.Equal(t, StatusExpired, after.Status, "at %s", now)
		assert.Equal(t, "not-satisfied", after.ReportedStatus)
		assert.True(t, after.Expires.Equal(expires), "expires is kept")
	}
}

// Without expires a stream keeps its last status however old it is.
func TestEvidenceSubjectWithoutExpiresNeverExpires(t *testing.T) {
	doc := buildEvidenceSubject(evidenceWith("satisfied", nil), nil, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	assert.Equal(t, "satisfied", doc.Status)
	assert.Equal(t, "satisfied", doc.ReportedStatus)
	assert.True(t, doc.Expires.IsZero())
}

// Rules see both fields, and the JSON document carries them.
func TestEvidenceSubjectExpiredInCEL(t *testing.T) {
	env, err := NewEvidenceEnv(0)
	assert.NoError(t, err)
	expires := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	doc := buildEvidenceSubject(evidenceWith("not-satisfied", &expires), nil, expires)

	expired, err := env.Compile(ExprWhen, `subject.status == "expired" && subject.reported_status == "not-satisfied"`)
	assert.NoError(t, err)
	matched, err := expired.EvalBool(Activation{Subject: doc, Now: expires})
	assert.NoError(t, err)
	assert.True(t, matched)

	raw, err := doc.Document()
	assert.NoError(t, err)
	assert.Contains(t, string(raw), `"status":"expired"`)
	assert.Contains(t, string(raw), `"reported-status":"not-satisfied"`, "JSON keys are kebab-case")
	assert.NotContains(t, string(raw), `reported_status`)
}
