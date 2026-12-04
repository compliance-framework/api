package rules

import (
	"encoding/json"
	"time"
)

// EvidenceSubject is the subject document of the evidence source: one evidence stream as of
// its latest evidence (docs/effectors/triggers.md, Sources). It's part of the rules
// contract: fields are only ever added. CEL sees the `cel` names (snake_case), JSON the
// `json` names (kebab-case): reported_status in an expression is reported-status in JSON.
type EvidenceSubject struct {
	ID    string `cel:"id" json:"id"`
	Title string `cel:"title" json:"title"`
	// Status is the latest evidence's state, or StatusExpired once it has expired.
	Status string `cel:"status" json:"status"`
	// ReportedStatus is always the latest evidence's own state, expired or not.
	ReportedStatus string               `cel:"reported_status" json:"reported-status"`
	Labels         map[string]string    `cel:"labels" json:"labels"`
	Start          time.Time            `cel:"start" json:"start"`
	End            time.Time            `cel:"end" json:"end"`
	Expires        time.Time            `cel:"expires" json:"expires,omitzero"`
	Subjects       []EvidenceSubjectRef `cel:"subjects" json:"subjects"`
	Components     []EvidenceComponent  `cel:"components" json:"components"`
}

// StatusExpired is the status of a stream whose latest evidence has expired: it stays
// expired until new evidence arrives.
const StatusExpired = "expired"

// Expired reports whether the latest evidence has an expiry and it has passed at now.
func (s *EvidenceSubject) Expired(now time.Time) bool {
	return !s.Expires.IsZero() && !now.Before(s.Expires)
}

// EvidenceSubjectRef is one subject the evidence is about.
type EvidenceSubjectRef struct {
	ID    string         `cel:"id" json:"id"`
	Type  string         `cel:"type" json:"type"`
	Title string         `cel:"title" json:"title"`
	Props []EvidenceProp `cel:"props" json:"props"`
	Links []EvidenceLink `cel:"links" json:"links"`
}

// EvidenceProp is an OSCAL property.
type EvidenceProp struct {
	Name  string `cel:"name" json:"name"`
	Ns    string `cel:"ns" json:"ns,omitzero"`
	Value string `cel:"value" json:"value"`
}

// EvidenceLink is an OSCAL link.
type EvidenceLink struct {
	Href string `cel:"href" json:"href"`
	Rel  string `cel:"rel" json:"rel,omitzero"`
}

// EvidenceComponent is a component the evidence is about. A component's identity in CCF is
// its identity labels.
type EvidenceComponent struct {
	ID     string            `cel:"id" json:"id"`
	Title  string            `cel:"title" json:"title"`
	Labels map[string]string `cel:"labels" json:"labels"`
}

// Document is the subject document as JSON (kebab-case), as stored on matches and shown in
// previews and effects.
func (s *EvidenceSubject) Document() (json.RawMessage, error) {
	return json.Marshal(s)
}
