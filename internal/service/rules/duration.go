package rules

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var daysPrefix = regexp.MustCompile(`^(\d+)d`)

// MaxDurationDays bounds a rule duration (ten years): with each of `for`, `delay` and
// `repeat` at most that, their sums stay far inside time.Duration.
const (
	MaxDurationDays = 3650
	MaxDuration     = MaxDurationDays * 24 * time.Hour
)

// ParseDuration parses a rule duration (`for`, `delay`, `repeat`) into whole seconds. It
// takes Go durations plus a leading day count ("7d", "1d12h", "30m"). Empty is 0; the most is
// MaxDuration (3650d).
func ParseDuration(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	var total time.Duration
	rest := s
	if m := daysPrefix.FindStringSubmatch(rest); m != nil {
		days, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || days > MaxDurationDays {
			return 0, fmt.Errorf("invalid duration %q: at most 3650d", s)
		}
		total = time.Duration(days) * 24 * time.Hour
		rest = rest[len(m[0]):]
	}
	if rest != "" {
		if strings.HasPrefix(rest, "-") || strings.HasPrefix(rest, "+") {
			return 0, fmt.Errorf("invalid duration %q: must not be negative", s)
		}
		d, err := time.ParseDuration(rest)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: use a number and a unit (s, m, h, d), such as 30m or 7d", s)
		}
		if d > MaxDuration {
			return 0, fmt.Errorf("invalid duration %q: at most 3650d", s)
		}
		total += d
	}
	if total < 0 {
		return 0, fmt.Errorf("invalid duration %q: must not be negative", s)
	}
	if total > MaxDuration {
		return 0, fmt.Errorf("invalid duration %q: at most 3650d", s)
	}
	if total%time.Second != 0 {
		return 0, fmt.Errorf("invalid duration %q: must be whole seconds", s)
	}
	return int64(total / time.Second), nil
}

// FormatDuration renders seconds the way ParseDuration reads them ("7d", "1d12h", "30m"),
// or "" for 0.
func FormatDuration(seconds int64) string {
	if seconds <= 0 {
		return ""
	}
	var b strings.Builder
	days := seconds / 86400
	rest := time.Duration(seconds%86400) * time.Second
	if days > 0 {
		fmt.Fprintf(&b, "%dd", days)
	}
	if rest > 0 {
		// time.Duration renders 1h30m as "1h30m0s" and 2h as "2h0m0s".
		s := rest.String()
		if strings.HasSuffix(s, "m0s") {
			s = strings.TrimSuffix(s, "0s")
		}
		if strings.HasSuffix(s, "h0m") {
			s = strings.TrimSuffix(s, "0m")
		}
		b.WriteString(s)
	}
	return b.String()
}
