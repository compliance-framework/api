package effector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/compliance-framework/api/pkg/effector/params"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk/types"
)

// ValidationError is a 422 with errors by field path.
type ValidationError struct {
	Fields map[string]any
}

func (e *ValidationError) Error() string {
	return "invalid: " + fieldsText(e.Fields)
}

// MalformedError is a 400 with errors by field path: a body the API can't store as sent.
type MalformedError struct {
	Fields map[string]any
}

func (e *MalformedError) Error() string {
	return "malformed: " + fieldsText(e.Fields)
}

func fieldsText(fields map[string]any) string {
	parts := make([]string, 0, len(fields))
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		parts = append(parts, fmt.Sprintf("%s: %v", k, fields[k]))
	}
	return strings.Join(parts, "; ")
}

type fieldErrors map[string]any

func (fe fieldErrors) add(field, format string, args ...any) {
	if _, ok := fe[field]; !ok {
		fe[field] = fmt.Sprintf(format, args...)
	}
}

func (fe fieldErrors) err() error {
	if len(fe) == 0 {
		return nil
	}
	return &ValidationError{Fields: fe}
}

// ValidateRegistration checks a registration body (wire-interface.md, the 422 row): effect
// labels, rule kinds, on-clear, unique action names, target patterns and their schemes, and
// value patterns. The base URL is checked separately.
func ValidateRegistration(reg types.EffectorRegistration) error {
	fe := fieldErrors{}
	names := map[string]bool{}
	for i, a := range reg.Actions {
		p := fmt.Sprintf("actions[%d]", i)
		switch {
		case !agentconfig.ActionNamePattern.MatchString(a.Name):
			fe.add(p+".name", "%q must match %s", a.Name, agentconfig.ActionNamePattern.String())
		case names[a.Name]:
			fe.add(p+".name", "duplicate action name %q", a.Name)
		}
		names[a.Name] = true
		if strings.TrimSpace(a.Plugin) == "" {
			fe.add(p+".plugin", "required")
		}
		if !agentconfig.EffectPattern.MatchString(a.Effect) {
			fe.add(p+".effect", "effect %q must be a lowercase slug matching %s", a.Effect, agentconfig.EffectPattern.String())
		}
		if len(a.RuleKinds) == 0 {
			fe.add(p+".rule-kinds", "at least one rule kind is required")
		}
		for _, k := range a.RuleKinds {
			if !slices.Contains(agentconfig.RuleKinds, k) {
				fe.add(p+".rule-kinds", "unknown rule kind %q (one of %s)", k, strings.Join(agentconfig.RuleKinds, ", "))
			}
		}
		if !slices.Contains(agentconfig.OnClearValues, a.OnClear) {
			fe.add(p+".on-clear", "%q must be one of %s", a.OnClear, strings.Join(agentconfig.OnClearValues, ", "))
		}
		schemes := map[string]bool{}
		for j, ts := range a.TargetSchemes {
			sp := fmt.Sprintf("%s.target-schemes[%d]", p, j)
			if !targets.ValidScheme(ts.Name) {
				fe.add(sp+".name", "invalid scheme %q", ts.Name)
			}
			schemes[ts.Name] = true
			if ts.ValuePattern != "" {
				if _, err := targets.CompileValuePattern(ts.ValuePattern); err != nil {
					fe.add(sp+".value-pattern", "%s", err.Error())
				}
			}
		}
		check := func(field string, patterns []string) {
			for k, raw := range patterns {
				pat, err := targets.ParsePattern(raw)
				if err != nil {
					fe.add(fmt.Sprintf("%s.%s[%d]", p, field, k), "%s", err.Error())
					continue
				}
				if !schemes[pat.Scheme] {
					fe.add(fmt.Sprintf("%s.%s[%d]", p, field, k), "scheme %q is not in target-schemes", pat.Scheme)
				}
			}
		}
		check("targets.include", a.Targets.Include)
		check("targets.exclude", a.Targets.Exclude)
		validateParams(p+".params", a.Params, fe)
	}
	return fe.err()
}

// validateParams checks an action's params: a schema inside the supported subset, defaults
// that match it, and locked paths it has ("*" always). Without a schema, defaults and locked
// paths other than "*" are rejected.
func validateParams(p string, ap *types.EffectorActionParams, fe fieldErrors) {
	if ap == nil {
		return
	}
	schema, err := params.Parse(ap.Schema)
	if err != nil {
		fe.add(p+".schema", "%s", err.Error())
		return
	}
	switch {
	case schema == nil && len(ap.Defaults) > 0:
		fe.add(p+".defaults", "defaults need a schema")
	case schema != nil:
		for _, e := range schema.Validate(ap.Defaults) {
			fe.add(joinPath(p+".defaults", e.Path), "%s", e.Message)
		}
	}
	for j, l := range ap.Locked {
		if l == params.LockAll {
			continue
		}
		if !schema.HasPath(l) {
			fe.add(fmt.Sprintf("%s.locked[%d]", p, j), "%q is not a parameter in the schema", l)
		}
	}
}

// storableText makes an agent's free text storable (effectors.StorableText): NUL dropped,
// invalid UTF-8 replaced. Its columns have no length limit, so nothing is cut.
func storableText(s string) string {
	return effectors.StorableText(s, math.MaxInt)
}

// nulMessage is the field error of a NUL character in JSON the API stores as jsonb: Postgres
// rejects it there (22P05).
const nulMessage = "must not contain a NUL character"

// NULFieldErrors is a field error for each value of v's JSON under path (v itself for a
// string) whose strings or object keys hold a NUL character, nil when none does. Postgres
// rejects a NUL in text (22021) and jsonb (22P05), so input the API stores is checked with it.
func NULFieldErrors(path string, v any) map[string]any {
	fe := fieldErrors{}
	addNULPaths(fe, path, v)
	if len(fe) == 0 {
		return nil
	}
	return fe
}

// addNULPaths adds a field error for each value of v's JSON under path whose strings or
// object keys hold a NUL character.
func addNULPaths(fe fieldErrors, path string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return // not JSON: validation reports it
	}
	var decoded any
	if json.Unmarshal(raw, &decoded) == nil {
		nulPaths(fe, path, decoded)
	}
}

func nulPaths(fe fieldErrors, path string, v any) {
	switch x := v.(type) {
	case string:
		if strings.ContainsRune(x, 0) {
			fe.add(path, nulMessage)
		}
	case map[string]any:
		for k, e := range x {
			if strings.ContainsRune(k, 0) {
				fe.add(path, nulMessage)
				continue
			}
			nulPaths(fe, path+"."+k, e)
		}
	case []any:
		for i, e := range x {
			nulPaths(fe, fmt.Sprintf("%s[%d]", path, i), e)
		}
	}
}

// surrogateEscape is a JSON escape of a UTF-16 surrogate (\ud800 to \udfff).
var surrogateEscape = regexp.MustCompile(`\\u[dD][89a-fA-F][0-9a-fA-F]{2}`)

// storableJSON is raw JSON the API stores as jsonb as sent (a params schema), made storable:
// JSON with invalid UTF-8 or a surrogate escape (Postgres rejects one unpaired, 22021 and
// 22P02) is decoded and re-encoded, which turns them into U+FFFD (and a pair into its
// character), as decoding does for the rest of the body. Other JSON, and JSON that isn't
// valid (validation rejects it), is kept as sent.
func storableJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || !json.Valid(raw) || (utf8.Valid(raw) && !surrogateEscape.Match(raw)) {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return raw
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n"))
}

// StorableRegistration makes a registration storable. Its free text (the version and the
// descriptions) goes through StorableText, and a params schema with invalid UTF-8 or an
// unpaired surrogate escape gets U+FFFD in their place (storableJSON). A NUL character
// anywhere else in an action (its identifiers, patterns, params schema, defaults and locks,
// stored as text or jsonb) is a *MalformedError.
func StorableRegistration(reg types.EffectorRegistration) (types.EffectorRegistration, error) {
	reg.Version = storableText(reg.Version)
	actions := slices.Clone(reg.Actions)
	fe := fieldErrors{}
	for i := range actions {
		a := &actions[i]
		a.Description = storableText(a.Description)
		a.TargetSchemes = slices.Clone(a.TargetSchemes)
		for j := range a.TargetSchemes {
			a.TargetSchemes[j].Description = storableText(a.TargetSchemes[j].Description)
		}
		if a.Params != nil {
			p := *a.Params
			p.Schema = storableJSON(p.Schema)
			a.Params = &p
		}
		addNULPaths(fe, fmt.Sprintf("actions[%d]", i), *a)
	}
	reg.Actions = actions
	if len(fe) > 0 {
		return reg, &MalformedError{Fields: fe}
	}
	return reg, nil
}

// StorableStatusReport makes a status report storable. Its free text (the message, and the
// rel and title of links) goes through StorableText. A NUL character in refs (jsonb) is a
// *MalformedError, and so is an observed-at outside the years 1 to 9999 in UTC: Postgres
// stores it, but the effect's documents could no longer be encoded as JSON. observed-at is
// returned in UTC.
func StorableStatusReport(r types.EffectStatusReport) (types.EffectStatusReport, error) {
	fe := fieldErrors{}
	addNULPaths(fe, "refs", r.Refs)
	if !r.ObservedAt.IsZero() {
		r.ObservedAt = r.ObservedAt.UTC()
		if y := r.ObservedAt.Year(); y < 1 || y > 9999 {
			fe.add("observed-at", "must be between the years 1 and 9999 in UTC")
		}
	}
	if len(fe) > 0 {
		return r, &MalformedError{Fields: fe}
	}
	r.Message = storableText(r.Message)
	if r.Links != nil {
		links := make([]types.EffectLink, len(r.Links))
		for i, l := range r.Links {
			links[i] = types.EffectLink{Rel: storableText(l.Rel), Href: l.Href, Title: storableText(l.Title)}
		}
		r.Links = links
	}
	return r, nil
}

// ValidateHeartbeat checks a heartbeat's effector block: a NUL character in held_digest is a
// *MalformedError (Postgres can't store it).
func ValidateHeartbeat(block types.EffectorHeartbeat) error {
	if strings.ContainsRune(block.HeldDigest, 0) {
		return &MalformedError{Fields: map[string]any{"effector.held_digest": nulMessage}}
	}
	return nil
}

func joinPath(prefix, path string) string {
	if path == "" {
		return prefix
	}
	return prefix + "." + path
}

// CheckBaseURL normalizes a base URL an admin sets, rejecting http unless allowInsecure.
func CheckBaseURL(raw string, allowInsecure bool) (string, error) {
	normalized, err := targets.NormalizeBaseURL(raw)
	if err != nil {
		return "", err
	}
	if !allowInsecure && !strings.HasPrefix(normalized, "https://") {
		return "", fmt.Errorf("%w %q: must be https (CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS allows http)", targets.ErrInvalidBaseURL, raw)
	}
	return normalized, nil
}
