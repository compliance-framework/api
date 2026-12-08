package targets

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseIdentity(t *testing.T) {
	tests := []struct {
		in      string
		scheme  string
		value   string
		wantErr bool
	}{
		{in: "github-repo:github.com/acme/repo-1", scheme: "github-repo", value: "github.com/acme/repo-1"},
		{in: "slack-channel:#platform", scheme: "slack-channel", value: "#platform"},
		{in: "url:https://example.com:8443/x", scheme: "url", value: "https://example.com:8443/x"}, // first ':' splits
		{in: "a1-b:x", scheme: "a1-b", value: "x"},
		{in: "s:with space", scheme: "s", value: "with space"},
		{in: "no-colon", wantErr: true},
		{in: ":value", wantErr: true},
		{in: "Github:x", wantErr: true},
		{in: "1abc:x", wantErr: true},
		{in: "a_b:x", wantErr: true},
		{in: "a*:x", wantErr: true},
		{in: "scheme:", wantErr: true},
		{in: "scheme:tab\there", wantErr: true},
		{in: "scheme:\xff", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			id, err := ParseIdentity(tt.in)
			if tt.wantErr {
				require.Error(t, err)
				assert.True(t, errors.Is(err, ErrInvalidIdentity))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.scheme, id.Scheme)
			assert.Equal(t, tt.value, id.Value)
			assert.Equal(t, tt.in, id.String())
		})
	}
}

func TestParsePatternErrors(t *testing.T) {
	for _, in := range []string{
		"nocolon",
		"*:x",          // no wildcards in the scheme
		"github-*:x",   // no wildcards in the scheme
		"Slack:x",      // uppercase scheme
		"slack:",       // empty glob
		`slack:abc\`,   // trailing escape
		"slack:a\x00b", // non-printable
	} {
		t.Run(in, func(t *testing.T) {
			_, err := ParsePattern(in)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidPattern))
		})
	}
}

func TestPatternMatch(t *testing.T) {
	tests := []struct {
		pattern  string
		match    []string
		nonMatch []string
	}{
		// The examples from effector-interface.md "Target pattern grammar".
		{
			pattern:  "github-repo:github.com/acme/*",
			match:    []string{"github-repo:github.com/acme/repo-1"},
			nonMatch: []string{"github-repo:github.com/acme/team/repo-1", "github-repo:github.com/ACME/repo-1"},
		},
		{
			pattern:  "github-repo:github.com/acme/**",
			match:    []string{"github-repo:github.com/acme/team/repo-1", "github-repo:github.com/acme/repo-1"},
			nonMatch: []string{"github-repo:github.com/other/repo-1"},
		},
		{
			pattern:  "slack-channel:#platform-*",
			match:    []string{"slack-channel:#platform-alerts"},
			nonMatch: []string{"slack-channel:#platform"},
		},
		{
			pattern:  "slack-user:*",
			match:    []string{"slack-user:U123", "slack-user:alice@example.com"},
			nonMatch: []string{"slack-channel:U123", "slack-user:a/b"},
		},
		// Further grammar cases.
		{
			pattern:  "s:a?c",
			match:    []string{"s:abc", "s:a-c"},
			nonMatch: []string{"s:ac", "s:abbc", "s:a/c"},
		},
		{
			pattern:  `s:a\*b`,
			match:    []string{"s:a*b"},
			nonMatch: []string{"s:axb", "s:ab"},
		},
		{
			pattern:  `s:a\?\\`,
			match:    []string{`s:a?\`},
			nonMatch: []string{`s:ab\`},
		},
		{
			pattern:  "s:**/end",
			match:    []string{"s:a/b/c/end", "s:x/end", "s:/end"},
			nonMatch: []string{"s:end", "s:a/b/endx"},
		},
		{
			pattern:  "s:*",
			match:    []string{"s:x"},
			nonMatch: []string{"s:a/b"},
		},
		{
			pattern:  "s:exact",
			match:    []string{"s:exact"},
			nonMatch: []string{"s:exactly", "s:Exact", "s:xexact"}, // whole value, case-sensitive
		},
		{
			pattern:  "url:https://*.acme.com/**",
			match:    []string{"url:https://api.acme.com/v1/x"},
			nonMatch: []string{"url:https://api.other.com/v1"},
		},
		{
			pattern:  "s:a*b*c",
			match:    []string{"s:abc", "s:aXbYc", "s:abbbc"},
			nonMatch: []string{"s:acb", "s:a/b/c"},
		},
		{
			pattern:  "s:ü*",
			match:    []string{"s:über"},
			nonMatch: []string{"s:uber"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			p, err := ParsePattern(tt.pattern)
			require.NoError(t, err)
			assert.Equal(t, tt.pattern, p.String())
			for _, m := range tt.match {
				assert.True(t, p.MatchString(m), "%s should match %s", tt.pattern, m)
			}
			for _, m := range tt.nonMatch {
				assert.False(t, p.MatchString(m), "%s should not match %s", tt.pattern, m)
			}
		})
	}
}

func TestPatternMatchMalformedIdentity(t *testing.T) {
	assert.False(t, MustParsePattern("s:**").MatchString("s:"))
	assert.False(t, MustParsePattern("s:**").MatchString("nocolon"))
}

func TestPatternMatchNoExponentialBacktracking(t *testing.T) {
	p := MustParsePattern("s:" + strings.Repeat("**a", 30) + "b")
	value := "s:" + strings.Repeat("a", 5000)
	assert.False(t, p.MatchString(value))
}

func TestMatcher(t *testing.T) {
	// From the effector-interface.md example config.
	m, err := NewMatcher(
		[]string{"slack-channel:#platform", "slack-channel:#platform-*"},
		[]string{"slack-channel:#platform-exec"},
	)
	require.NoError(t, err)
	assert.True(t, m.AllowsString("slack-channel:#platform"))
	assert.True(t, m.AllowsString("slack-channel:#platform-alerts"))
	assert.False(t, m.AllowsString("slack-channel:#platform-exec"))
	assert.False(t, m.AllowsString("slack-channel:#general"))
	assert.False(t, m.AllowsString("slack-user:#platform"))
	assert.False(t, m.AllowsString("garbage"))
	assert.Equal(t, []string{"slack-channel"}, m.Schemes())

	// "every repo in acme except acme/prod-*"
	m, err = NewMatcher([]string{"github-repo:github.com/acme/*"}, []string{"github-repo:github.com/acme/prod-*"})
	require.NoError(t, err)
	assert.True(t, m.AllowsString("github-repo:github.com/acme/repo-1"))
	assert.False(t, m.AllowsString("github-repo:github.com/acme/prod-db"))

	// No include: nothing allowed (allowlist).
	m, err = NewMatcher(nil, nil)
	require.NoError(t, err)
	assert.False(t, m.AllowsString("s:x"))
	var nilM *Matcher
	assert.False(t, nilM.AllowsString("s:x"))

	_, err = NewMatcher([]string{"ok:x", "Bad:x"}, []string{"also bad"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "include")
	assert.Contains(t, err.Error(), "exclude")
	assert.True(t, errors.Is(err, ErrInvalidPattern))
}

func TestValuePattern(t *testing.T) {
	vp, err := CompileValuePattern(`^github\.com/[^/]+/[^/]+$`)
	require.NoError(t, err)
	assert.True(t, vp.MatchValue("github.com/acme/repo-1"))
	assert.False(t, vp.MatchValue("github.com/acme/team/repo-1"))
	assert.Equal(t, `^github\.com/[^/]+/[^/]+$`, vp.String())

	// Anchored even when written without anchors.
	vp, err = CompileValuePattern(`#[a-z0-9_-]+`)
	require.NoError(t, err)
	assert.True(t, vp.MatchValue("#platform"))
	assert.False(t, vp.MatchValue("x#platform"))
	assert.False(t, vp.MatchValue("#platform!"))

	// Alternation stays anchored as a whole.
	vp, err = CompileValuePattern(`a|b`)
	require.NoError(t, err)
	assert.True(t, vp.MatchValue("a"))
	assert.False(t, vp.MatchValue("ab"))

	// Expressions that are only valid inside the anchoring wrapper would escape it.
	for _, bad := range []string{"", "(", `(?<=x)y`, "a{2,1}", "a)|(.*", ")("} {
		_, err := CompileValuePattern(bad)
		require.Error(t, err, bad)
		assert.True(t, errors.Is(err, ErrInvalidValuePattern))
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"https://agent-platform.acme.internal", "https://agent-platform.acme.internal"},
		{"https://agent-platform.acme.internal/", "https://agent-platform.acme.internal"},
		{"HTTPS://Agent-Platform.ACME.internal:443/", "https://agent-platform.acme.internal"},
		{"http://localhost:80", "http://localhost"},
		{"http://localhost:8080/", "http://localhost:8080"},
		{"https://host:80", "https://host:80"}, // only the scheme's own default port is dropped
		{"http://host:443", "http://host:443"},
		{"https://host/Base/Path//", "https://host/Base/Path"}, // path case is kept
		{"https://[::1]:443/x", "https://[::1]/x"},
		{"https://[::1]:8443", "https://[::1]:8443"},
		{"https://host:", "https://host"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := NormalizeBaseURL(tt.in)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			again, err := NormalizeBaseURL(got)
			require.NoError(t, err)
			assert.Equal(t, got, again, "normalisation is idempotent")
		})
	}

	for _, bad := range []string{
		"",
		" https://host",
		"host",
		"ftp://host",
		"https://",
		"https:///path",
		"https://host?x=1",
		"https://host/?",
		"https://host#frag",
		"https://host/#",
		"https://user:pass@host",
		"mailto:x@y",
		"https://host:notaport",
		"https://[fe80::1%25en0]:8443/x",
		"https://[fe80::1%25en0]",
	} {
		t.Run("bad "+bad, func(t *testing.T) {
			_, err := NormalizeBaseURL(bad)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidBaseURL))
		})
	}
}
