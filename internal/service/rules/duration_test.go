package rules

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDuration(t *testing.T) {
	cases := map[string]int64{
		"": 0, "0s": 0, "30m": 1800, "15m": 900, "24h": 86400, "7d": 604800, "1d12h": 129600, "90s": 90, " 2h ": 7200,
		"3650d": 315360000, "87600h": 315360000, "3649d24h": 315360000,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	// Ten years at most: for + delay + repeat must stay inside time.Duration.
	for _, bad := range []string{"soon", "-5m", "1.5s", "d", "5", "1d-2h", "9999d", "3651d", "87601h", "3650d23h", "1500000h", "3650d2562047h"} {
		_, err := ParseDuration(bad)
		assert.Error(t, err, bad)
	}
}

func TestFormatDuration(t *testing.T) {
	cases := map[int64]string{0: "", 90: "1m30s", 1800: "30m", 3600: "1h", 5400: "1h30m", 86400: "1d", 129600: "1d12h", 604800: "7d"}
	for in, want := range cases {
		assert.Equal(t, want, FormatDuration(in), in)
		back, err := ParseDuration(want)
		require.NoError(t, err)
		assert.Equal(t, in, back)
	}
}
