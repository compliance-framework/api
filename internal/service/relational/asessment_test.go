package relational

import (
	"encoding/json"
	"os"
	"testing"

	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestAssessmentResult_OscalMarshalling(t *testing.T) {
	// This test is commented as observations, findings and risks are not yet implemented
	t.Run("Full Assessment Result", func(t *testing.T) {
		f, err := os.Open("./testdata/full_ar.json")
		assert.NoError(t, err)
		defer func() {
			err := f.Close()
			if err != nil {
				t.Logf("failed to close file: %v", err)
			}
		}()

		embed := struct {
			Results oscalTypes_1_1_3.AssessmentResults `json:"assessment-results"`
		}{}
		err = json.NewDecoder(f).Decode(&embed)
		assert.NoError(t, err)

		inputJson, err := json.Marshal(embed.Results)
		assert.NoError(t, err)

		ssp := &AssessmentResult{}
		// Use a random UUID for the catalogId parameter
		ssp.UnmarshalOscal(embed.Results)
		output := ssp.MarshalOscal()
		outputJson, err := json.Marshal(output)
		assert.NoError(t, err)
		assert.JSONEq(t, string(inputJson), string(outputJson))
	})
}

// A dependency keeps the task it depends on apart from the task that has it. Rows stored
// before that have only TaskID, and export it as they always have.
func TestTaskDependency_DependsOnTask(t *testing.T) {
	dependsOn := "cb95e1dd-1739-4cda-bb6c-16dcd914df3c"
	dep := (&TaskDependency{}).UnmarshalOscal(oscalTypes_1_1_3.TaskDependency{TaskUuid: dependsOn})
	// Saving it through Task.Dependencies points TaskID at the owning task.
	dep.TaskID = uuid.MustParse("a4b99433-ebcc-4b5b-ade3-583aa7198445")
	assert.Equal(t, dependsOn, dep.MarshalOscal().TaskUuid)

	legacy := TaskDependency{TaskID: dep.TaskID, Remarks: dep.Remarks}
	assert.Equal(t, dep.TaskID.String(), legacy.MarshalOscal().TaskUuid)
}

// Include and exclude subjects keep their type and the list they are in.
func TestAssessmentSubject_SelectionAndType(t *testing.T) {
	subject := (&AssessmentSubject{}).UnmarshalOscal(oscalTypes_1_1_3.AssessmentSubject{
		Type:            "component",
		IncludeSubjects: &[]oscalTypes_1_1_3.SelectSubjectById{{SubjectUuid: "94b80460-ed5d-4d97-86f1-e90d297d49ed", Type: "inventory-item"}},
		ExcludeSubjects: &[]oscalTypes_1_1_3.SelectSubjectById{{SubjectUuid: "74475f67-ce95-4af6-bb0c-f7c2833de38b", Type: "component"}},
	})
	assert.Equal(t, SubjectSelectionInclude, subject.IncludeSubjects[0].Selection)
	assert.Equal(t, SubjectSelectionExclude, subject.ExcludeSubjects[0].Selection)
	out := subject.MarshalOscal()
	assert.Equal(t, "inventory-item", (*out.IncludeSubjects)[0].Type)
	assert.Equal(t, "component", (*out.ExcludeSubjects)[0].Type)
}

// A part the document gave no uuid gets one as its key, marked as generated.
func TestAssessmentPart_UUIDGenerated(t *testing.T) {
	generated := (&AssessmentPart{}).UnmarshalOscal(oscalTypes_1_1_3.AssessmentPart{Name: "method"})
	assert.True(t, generated.UUIDGenerated)
	assert.NotNil(t, generated.ID)

	given := (&AssessmentPart{}).UnmarshalOscal(oscalTypes_1_1_3.AssessmentPart{Name: "method", UUID: "c0b1d2e3-f405-4a6b-8c7d-9e0f1a2b3c4d"})
	assert.False(t, given.UUIDGenerated)
}

// An assessment log entry keeps its uuid, and a related task its subjects and the
// identified subject's placeholder uuid.
func TestAssessmentLogEntry_Keeps(t *testing.T) {
	entry := (&AssessmentLogEntry{}).UnmarshalOscal(oscalTypes_1_1_3.AssessmentLogEntry{
		UUID: "715c47a8-05df-4b51-a68c-a7d6b6b8fd4e",
		RelatedTasks: &[]oscalTypes_1_1_3.RelatedTask{{
			TaskUuid: "e7a1c3f9-2b4d-4c6e-8f0a-1d3b5c7e9f21",
			Subjects: &[]oscalTypes_1_1_3.AssessmentSubject{{Type: "component", IncludeAll: &oscalTypes_1_1_3.IncludeAll{}}},
			IdentifiedSubject: &oscalTypes_1_1_3.IdentifiedSubject{
				SubjectPlaceholderUuid: "9c2e4a6b-8d0f-4e1a-b3c5-d7e9f1a3b5c7",
				Subjects:               []oscalTypes_1_1_3.AssessmentSubject{{Type: "inventory-item", IncludeAll: &oscalTypes_1_1_3.IncludeAll{}}},
			},
		}},
	})
	assert.Equal(t, "715c47a8-05df-4b51-a68c-a7d6b6b8fd4e", entry.ID.String())
	task := entry.MarshalOscal()
	related := (*task.RelatedTasks)[0]
	assert.Equal(t, "component", (*related.Subjects)[0].Type)
	assert.Equal(t, "9c2e4a6b-8d0f-4e1a-b3c5-d7e9f1a3b5c7", related.IdentifiedSubject.SubjectPlaceholderUuid)
}
