package types

import (
	"time"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
)

type Link oscalTypes_1_1_3.Link
type Property oscalTypes_1_1_3.Property

type OriginActor struct {
	UUID   uuid.UUID   `json:"uuid" yaml:"uuid"`
	Type   string      `json:"type" yaml:"type"`
	Title  string      `json:"title,omitempty" yaml:"title,omitempty"`
	RoleId string      `json:"role-id,omitempty" yaml:"role-id,omitempty"`
	Links  *[]Link     `json:"links,omitempty" yaml:"links,omitempty"`
	Props  *[]Property `json:"props,omitempty" yaml:"props,omitempty"`
}

type Origin struct {
	Actors []OriginActor `json:"actors" yaml:"actors"`
}

type Step struct {
	UUID        uuid.UUID  `json:"uuid,omitempty"`
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description,omitempty"`
	Remarks     string     `json:"remarks,omitempty"`
	Props       []Property `json:"props,omitempty"`
	Links       []Link     `json:"links,omitempty"`
}

type Activity struct {
	UUID        uuid.UUID  `json:"uuid,omitempty"`
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description,omitempty"`
	Remarks     string     `json:"remarks,omitempty"`
	Props       []Property `json:"props,omitempty"`
	Links       []Link     `json:"links,omitempty"`
	Steps       []Step     `json:"steps,omitempty"`
}

type ComponentIdentifier struct {
	Identifier string `json:"identifier,omitempty"`
}

type InventoryItem struct {
	// user/chris@linguine.tech
	// operating-system/ubuntu/22.4
	// web-server/ec2/i-12345
	Identifier string `json:"identifier,omitempty"`

	// "operating-system"	description="System software that manages computer hardware, software resources, and provides common services for computer programs."
	// "database"			description="An electronic collection of data, or information, that is specially organized for rapid search and retrieval."
	// "web-server"			description="A system that delivers content or services to end users over the Internet or an intranet."
	// "dns-server"			description="A system that resolves domain names to internet protocol (IP) addresses."
	// "email-server"		description="A computer system that sends and receives electronic mail messages."
	// "directory-server"	description="A system that stores, organizes and provides access to directory information in order to unify network resources."
	// "pbx"				description="A private branch exchange (PBX) provides a a private telephone switchboard."
	// "firewall"			description="A network security system that monitors and controls incoming and outgoing network traffic based on predetermined security rules."
	// "router"				description="A physical or virtual networking device that forwards data packets between computer networks."
	// "switch"				description="A physical or virtual networking device that connects devices within a computer network by using packet switching to receive and forward data to the destination device."
	// "storage-array"		description="A consolidated, block-level data storage capability."
	// "appliance"			description="A physical or virtual machine that centralizes hardware, software, or services for a specific purpose."
	Type                  string                `json:"type,omitempty"`
	Title                 string                `json:"title,omitempty"`
	Description           string                `json:"description,omitempty"`
	Remarks               string                `json:"remarks,omitempty"`
	Props                 []Property            `json:"props,omitempty"`
	Links                 []Link                `json:"links,omitempty"`
	ImplementedComponents []ComponentIdentifier `json:"implemented-components,omitempty"`
}

type PortRange struct {
	End       int    `json:"end,omitempty" yaml:"end,omitempty"`
	Start     int    `json:"start,omitempty" yaml:"start,omitempty"`
	Transport string `json:"transport,omitempty" yaml:"transport,omitempty"`
}

type Protocol struct {
	Name       string       `json:"name,omitempty" yaml:"name,omitempty"`
	PortRanges *[]PortRange `json:"port-ranges,omitempty" yaml:"port-ranges,omitempty"`
	Title      string       `json:"title,omitempty" yaml:"title,omitempty"`
	UUID       uuid.UUID    `json:"uuid,omitempty" yaml:"uuid,omitempty"`
}

type Component struct {
	// components/common/ssh
	// components/common/github-repository
	// components/common/github-organisation
	// components/common/ubuntu-22
	// components/internal/auth-policy
	Identifier string `json:"identifier,omitempty"`

	// Software
	// Service
	Type        string     `json:"type,omitempty"`
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description,omitempty"`
	Remarks     string     `json:"remarks,omitempty"`
	Purpose     string     `json:"purpose,omitempty"`
	Protocols   []Protocol `json:"protocols,omitempty"`
	Props       []Property `json:"props,omitempty"`
	Links       []Link     `json:"links,omitempty"`
}

type Subject struct {
	// SubjectUUID names an existing subject: a defined component, SSP system component, party
	// or user (GET /api/subjects). The API takes the subject's type and title from it, and
	// ignores Identifier.
	SubjectUUID *uuid.UUID `json:"subject-uuid,omitempty"`
	// Title is the subject's display title. The API doesn't use it yet: a SubjectUUID
	// subject takes its title from the subject named.
	Title string `json:"title,omitempty"`

	// Identifier is the legacy way to name a subject, used when SubjectUUID isn't set.
	Identifier string `json:"identifier,omitempty"`

	// InventoryItem
	// Component
	Type string `json:"type,omitempty"`

	Description string     `json:"description,omitempty"`
	Remarks     string     `json:"remarks,omitempty"`
	Props       []Property `json:"props,omitempty"`
	Links       []Link     `json:"links,omitempty"`
}

type ObjectiveStatus struct {
	Reason  string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Remarks string `json:"remarks,omitempty" yaml:"remarks,omitempty"`
	State   string `json:"state" yaml:"state"`
}

type Evidence struct {
	// UUID needs to remain consistent for a piece of evidence being collected periodically.
	// It represents the "stream" of the same observation being made over time.
	// For the same checks, performed on the same machine, the UUID for each check should remain the same.
	// For the same check, performed on two different machines, the UUID should differ.
	UUID        uuid.UUID `json:"uuid,omitempty"`
	Title       string    `json:"title,omitempty"`
	Description string    `json:"description,omitempty"`
	Remarks     *string   `json:"remarks,omitempty"`

	// Assigning labels to Evidence makes it searchable and easily usable in the UI
	Labels map[string]string `json:"labels,omitempty"`

	// When did we start collecting the evidence, and when did the process end, and how long is it valid for ?
	Start   time.Time  `json:"start"`
	End     time.Time  `json:"end"`
	Expires *time.Time `json:"expires,omitempty"`

	Props      []Property                   `json:"props,omitempty"`
	Links      []Link                       `json:"links,omitempty"`
	BackMatter *oscalTypes_1_1_3.BackMatter `json:"back-matter,omitempty"`

	// Who or What is generating this evidence
	Origins []Origin `json:"origins,omitempty"`
	// What steps did we take to create this evidence
	Activities     []Activity      `json:"activities,omitempty"`
	InventoryItems []InventoryItem `json:"inventory-items,omitempty"`
	// Which components of the subject are being observed. A tool, user, policy etc.
	Components []Component `json:"components,omitempty"`
	// Who or What are we providing evidence for. What's under test.
	Subjects []Subject `json:"subjects,omitempty"`
	// Did we satisfy what was being tested for, or did we fail ?
	Status ObjectiveStatus `json:"status"`

	// PolicyArtifacts names the stored artifacts (see Client.Artifact) the evidence was
	// produced from, so its evaluation can be played back. Optional.
	PolicyArtifacts *PolicyArtifacts `json:"policy-artifacts,omitempty"`
}

type ThreatRef struct {
	System     string  `json:"system"`
	ExternalID string  `json:"id"`
	Title      string  `json:"title"`
	URL        *string `json:"url,omitempty"`
}

type RemediationTask struct {
	Title      string `json:"title"`
	OrderIndex int    `json:"order-index"`
}

type Remediation struct {
	Title       string  `json:"title"`
	Description *string `json:"description,omitempty"`

	Tasks []RemediationTask `json:"tasks"`
}

type RiskTemplateLabelSchema struct {
	Key         string  `json:"key"`
	Description *string `json:"description,omitempty"`
}

type RiskTemplate struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Title          string  `json:"title"`
	Statement      string  `json:"statement"`
	LikelihoodHint *string `json:"likelihood-hint,omitempty"`
	ImpactHint     *string `json:"impact-hint,omitempty"`

	DedupeLabelKeys []string                  `json:"dedupe-label-keys,omitempty"`
	LabelSchema     []RiskTemplateLabelSchema `json:"label-schema,omitempty"`

	ViolationIds []string `json:"violation-ids"`

	ThreatRefs  []ThreatRef  `json:"threat-ids"`
	Remediation *Remediation `json:"remediation-template"`
	IsActive    *bool        `json:"is-active,omitempty"`
}

type SubjectTemplateSelectorLabel struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type SubjectTemplateLabelSchema struct {
	Key         string  `json:"key"`
	Description *string `json:"description,omitempty"`
}

type SubjectProp = Property

type SubjectLink = Link

type SubjectTemplate struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Type                string        `json:"type"`
	TitleTemplate       *string       `json:"title-template,omitempty"`
	DescriptionTemplate *string       `json:"description-template,omitempty"`
	PurposeTemplate     *string       `json:"purpose-template,omitempty"`
	RemarksTemplate     *string       `json:"remarks-template,omitempty"`
	IdentityLabelKeys   []string      `json:"identity-label-keys"`
	Props               []SubjectProp `json:"props"`
	Links               []SubjectLink `json:"links"`
	SourceMode          string        `json:"source-mode"`
	// DisplayPriority orders the subjects this template produces on evidence: higher first,
	// ties by template name. Unset means 0.
	DisplayPriority int `json:"display-priority,omitempty"`
	// ComponentType is the OSCAL component type of the components this template creates
	// (e.g. software, service). Unset means service.
	ComponentType  string                         `json:"component-type,omitempty"`
	SelectorLabels []SubjectTemplateSelectorLabel `json:"selector-labels"`
	LabelSchema    []SubjectTemplateLabelSchema   `json:"label-schema"`
}

// Heartbeat is the body of POST /api/agent/heartbeat.
type Heartbeat struct {
	UUID      uuid.UUID `json:"uuid"`
	CreatedAt time.Time `json:"created_at"`
	// R45: the APPLIED revision (0 = running from the file only). Never null: new agents always set it
	// (together with ConfigDigest) when mode != off. It is a pointer only so that absence (old agents,
	// mode off) stays distinguishable server-side.
	ConfigRevision *int64 `json:"config_revision,omitempty"`
	ConfigDigest   string `json:"config_digest,omitempty"` // Digest(effective); required when mode != off (R11)
	// Effector is sent by agents with effector plugins enabled; honored only on
	// agent-authenticated heartbeats. Use Client.Heartbeat.Send to read the response.
	Effector *EffectorHeartbeat `json:"effector,omitempty"`
}

// PolicyArtifacts are the digests of the artifacts a policy evaluation used, as returned by
// Client.Artifact.Upload.
type PolicyArtifacts struct {
	BundleDigest     string `json:"bundle-digest"`
	InputDigest      string `json:"input-digest"`
	PolicyDataDigest string `json:"policy-data-digest,omitempty"`
}

// Evidence batch statuses (EvidenceBatch.Status).
const (
	EvidenceBatchPending    = "pending"
	EvidenceBatchProcessing = "processing"
	EvidenceBatchCompleted  = "completed"
)

// Evidence batch item statuses (EvidenceBatchItem.Status).
const (
	EvidenceBatchItemPending   = "pending"
	EvidenceBatchItemSucceeded = "succeeded"
	EvidenceBatchItemFailed    = "failed"
)

// EvidenceBatch is a batch of evidence stored asynchronously, as returned by
// Client.Evidence.CreateBatch and GetBatch.
type EvidenceBatch struct {
	ID uuid.UUID `json:"id"`
	// SubmittedBy is who submitted the batch: "user:<email>" or "agent:<agent id>".
	SubmittedBy string              `json:"submitted-by"`
	Status      string              `json:"status"`
	Total       int                 `json:"total"`
	Pending     int                 `json:"pending"`
	Succeeded   int                 `json:"succeeded"`
	Failed      int                 `json:"failed"`
	AcceptedAt  time.Time           `json:"accepted-at"`
	Items       []EvidenceBatchItem `json:"items"`
}

// EvidenceBatchItem is the outcome of the evidence at Index in the batch request.
type EvidenceBatchItem struct {
	Index      int        `json:"index"`
	Status     string     `json:"status"`
	EvidenceID *uuid.UUID `json:"evidence-id,omitempty"`
	Error      string     `json:"error,omitempty"`
}
