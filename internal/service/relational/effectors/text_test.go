package effectors

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

func TestStorableText(t *testing.T) {
	tests := []struct {
		name, in string
		n        int
		want     string
	}{
		{"short", "abc", 5, "abc"},
		{"cut", "abc", 2, "ab"},
		{"inside a rune", "aé", 2, "a"},
		{"rune boundary", "aéb", 3, "aé"},
		{"short invalid UTF-8", "ok \xff\xfe", 1024, "ok �"},
		{"NUL", "a\x00b", 1024, "ab"},
		{"NUL and invalid", "\x00\xc3", 1024, "�"},
		{"zero", "abc", 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := StorableText(tt.in, tt.n)
			assert.Equal(t, tt.want, got)
			assert.True(t, utf8.ValidString(got))
		})
	}

	// A long body with an early invalid byte keeps its text, not nearly nothing.
	long := "x\xff" + strings.Repeat("y", 2000)
	got := StorableText(long, 1024)
	assert.Len(t, got, 1024)
	assert.True(t, utf8.ValidString(got))
	assert.True(t, strings.HasPrefix(got, "x�yyy"))
}
