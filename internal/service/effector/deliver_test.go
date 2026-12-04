package effector

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestWebhookID(t *testing.T) {
	id := uuid.MustParse("4d1a0000-0000-4000-8000-000000000001")
	assert.Equal(t, "dlv_4d1a0000000040008000000000000001_7", WebhookID(id, 7))
}

func TestRejectionReason(t *testing.T) {
	assert.Equal(t, "target-not-allowed", rejectionReason([]byte(`{"error":"target-not-allowed","message":"no"}`)))
	assert.Equal(t, "plain text", rejectionReason([]byte(" plain text ")))
	assert.Equal(t, "forbidden", rejectionReason(nil))
	long := rejectionReason([]byte(strings.Repeat("é", 150)))
	assert.LessOrEqual(t, len(long), 200)
	assert.Equal(t, strings.Repeat("é", 100), long, "cut on a rune boundary")
	// Storable as a rule error: no NUL, valid UTF-8 (Postgres would reject the row).
	assert.Equal(t, "ab", rejectionReason([]byte(`{"error":"a\u0000b"}`)))
	assert.Equal(t, "no \uFFFD", rejectionReason([]byte("no \xff")))
}

func TestRefusalReason(t *testing.T) {
	assert.Equal(t, "the agent refused the delivery (422, not retried): unknown-event: unknown event type effect.x",
		refusalReason(422, []byte(`{"error":"unknown-event","message":"unknown event type effect.x"}`)))
	assert.Equal(t, "the agent refused the delivery (413, not retried): too-large", refusalReason(413, []byte(`{"error":"too-large"}`)))
	assert.Equal(t, "the agent refused the delivery (400, not retried): bad body", refusalReason(400, []byte(" bad body\n")))
	assert.Equal(t, "the agent refused the delivery (431, not retried): Request Header Fields Too Large", refusalReason(431, nil))
	assert.Equal(t, "the agent refused the delivery (421, not retried): wrong-recipient: addressed to another agent",
		refusalReason(421, []byte(`{"error":"wrong-recipient","message":"addressed to another agent"}`)))

	for _, code := range []int{400, 413, 422, 431} {
		assert.True(t, permanentRefusal(code), "%d", code)
	}
	for _, code := range []int{200, 401, 403, 404, 409, 410, 421, 429, 500, 503} {
		assert.False(t, permanentRefusal(code), "%d", code)
	}
}
