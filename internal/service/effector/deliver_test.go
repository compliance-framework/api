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
