package effectors

import (
	"strings"
	"unicode/utf8"
)

// StorableText makes s storable in a Postgres text column, at most n bytes: invalid UTF-8 is
// replaced with U+FFFD and NUL bytes are dropped (Postgres rejects both, which would lose the
// whole row), then s is cut on a rune boundary. For text from outside CCF: an agent's
// response body, an evaluation error.
func StorableText(s string, n int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "")
	if len(s) <= n {
		return s
	}
	cut := max(n, 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
