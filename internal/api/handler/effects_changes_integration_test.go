//go:build integration

package handler

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/compliance-framework/api/internal/service"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

// sortedIDs are n new subject IDs, sorted (the order changes and history list them).
func sortedIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = uuid.NewString()
	}
	slices.Sort(ids)
	return ids
}

// The effect view lists the first 100 entered and left subjects of the document's changes and
// of each generation of the history, with totals; /changes pages through them.
func (suite *RulesApiIntegrationSuite) TestEffectChangesAndHistoryArePaged() {
	rule := suite.createRule()
	now := time.Now().UTC().Truncate(time.Second)
	from := int64(0)
	effect := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *suite.agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: "slack-user:UCHANGES", State: effectors.EffectStateActive, Generation: 2,
		Transition: "updated", ActiveSince: &now, ChangesFrom: &from,
	}
	suite.Require().NoError(suite.DB.Create(&effect).Error)
	// Generation 1: 150 subjects entered, 130 of which still hold. Generation 2: 120 others left.
	entered, left := sortedIDs(150), sortedIDs(120)
	var current []string
	for i, id := range entered {
		if i%15 == 14 { // 10 of them left again, unrecorded: neither entered nor left now
			continue
		}
		if len(current) == 130 {
			break
		}
		current = append(current, id)
	}
	suite.Require().Len(current, 130)
	rows := make([]effectors.EffectSubject, 0, len(current))
	for _, id := range current {
		rows = append(rows, effectors.EffectSubject{EffectID: effect.ID, SubjectID: uuid.MustParse(id), MatchedSince: now, EnteredAt: &now})
	}
	suite.Require().NoError(suite.DB.Create(&rows).Error)
	suite.Require().NoError(suite.DB.Create(&[]effectors.EffectHistory{
		{EffectID: effect.ID, Generation: 1, Transition: "activated", State: "active", Entered: datatypes.NewJSONSlice(entered), Left: datatypes.NewJSONSlice([]string{}), At: now},
		{EffectID: effect.ID, Generation: 2, Transition: "updated", State: "active", Entered: datatypes.NewJSONSlice([]string{}), Left: datatypes.NewJSONSlice(left), At: now},
	}).Error)

	rec := suite.do("GET", "/api/effects/"+effect.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	got := decodeData[effectResponse](suite, rec)
	changes := got.Document.Effect.Trigger.Changes
	suite.Equal(current[:100], changes.Entered, "the first 100 entered, by ID")
	suite.Equal(left[:100], changes.Left, "the first 100 left, by ID")
	suite.Equal(&effectChangesTotalResponse{Entered: 130, Left: 120}, got.DocumentChangesTotal)

	page := func(query string) service.ListResponse[effectChangeResponse] {
		rec := suite.do("GET", "/api/effects/"+effect.ID.String()+"/changes"+query, nil)
		suite.Require().Equal(200, rec.Code, rec.Body.String())
		var resp service.ListResponse[effectChangeResponse]
		suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp
	}
	first := page("")
	suite.Equal(int64(250), first.Total)
	suite.Equal(100, first.Limit)
	suite.Require().Len(first.Data, 100)
	suite.Equal(effectChangeResponse{ID: current[0], Change: "entered"}, first.Data[0])
	second := page("?page=2")
	suite.Require().Len(second.Data, 100)
	suite.Equal(effectChangeResponse{ID: current[129], Change: "entered"}, second.Data[29], "entered first")
	suite.Equal(effectChangeResponse{ID: left[0], Change: "left"}, second.Data[30])
	suite.Len(page("?page=3").Data, 50)
	capped := page("?limit=1000")
	suite.Equal(500, capped.Limit, "the limit is capped at 500")
	suite.Len(capped.Data, 250)

	gen1 := page("?generation=1&limit=500")
	suite.Equal(int64(150), gen1.Total, "every subject that entered with generation 1, holding or not")
	suite.Equal(entered[149], gen1.Data[149].ID)
	gen2 := page("?generation=2&page=2&limit=100")
	suite.Equal(int64(120), gen2.Total)
	suite.Require().Len(gen2.Data, 20)
	suite.Equal(effectChangeResponse{ID: left[119], Change: "left"}, gen2.Data[19])

	suite.Equal(404, suite.do("GET", "/api/effects/"+effect.ID.String()+"/changes?generation=9", nil).Code)
	suite.Equal(400, suite.do("GET", "/api/effects/"+effect.ID.String()+"/changes?generation=x", nil).Code)
	suite.Equal(400, suite.do("GET", "/api/effects/"+effect.ID.String()+"/changes?generation=0", nil).Code)
	suite.Equal(404, suite.do("GET", "/api/effects/"+uuid.NewString()+"/changes", nil).Code)
	suite.Equal(400, suite.do("GET", "/api/effects/nope/changes", nil).Code)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/history", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var history service.ListResponse[effectHistoryResponse]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &history))
	suite.Equal(int64(2), history.Total)
	suite.Require().Len(history.Data, 2)
	suite.Equal(int64(2), history.Data[0].Generation, "newest first")
	suite.Equal(left[:100], history.Data[0].Left)
	suite.Equal(int64(120), history.Data[0].LeftTotal)
	suite.Equal([]string{}, history.Data[0].Entered)
	suite.Equal(int64(0), history.Data[0].EnteredTotal)
	suite.Equal(entered[:100], history.Data[1].Entered)
	suite.Equal(int64(150), history.Data[1].EnteredTotal)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/history?page=2&limit=1", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &history))
	suite.Require().Len(history.Data, 1)
	suite.Equal(int64(1), history.Data[0].Generation)
	suite.Equal(2, history.TotalPages)
	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/history?limit=1000", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &history))
	suite.Equal(100, history.Limit, "the history limit is capped at 100")
	suite.Len(history.Data, 2)
	suite.Equal(400, suite.do("GET", "/api/effects/"+effect.ID.String()+"/history?page=0", nil).Code)
}

// GET one effect stays small however many subjects entered it: 5000 subjects that entered
// with one generation are 5000 IDs in its changes and its history.
func (suite *RulesApiIntegrationSuite) TestEffectViewOfManySubjectsIsSmall() {
	rule := suite.createRule()
	now := time.Now().UTC().Truncate(time.Second)
	from := int64(0)
	effect := effectors.Effect{
		RuleID: rule.ID, RuleActionID: rule.Actions[0].ID, AgentID: *suite.agent.ID, EffectorAction: "notify-owner",
		TargetIdentity: "slack-user:UBIG", State: effectors.EffectStateActive, Generation: 1,
		Transition: "activated", ActiveSince: &now, ChangesFrom: &from,
	}
	suite.Require().NoError(suite.DB.Create(&effect).Error)
	ids := sortedIDs(5000)
	subjects := make([]effectors.EffectSubject, 0, len(ids))
	matches := make([]effectors.RuleSubjectMatch, 0, len(ids))
	for i, id := range ids {
		subjects = append(subjects, effectors.EffectSubject{EffectID: effect.ID, SubjectID: uuid.MustParse(id), MatchedSince: now, EnteredAt: &now})
		matches = append(matches, effectors.RuleSubjectMatch{RuleID: rule.ID, SubjectID: uuid.MustParse(id), MatchedSince: now, Document: datatypes.JSON(fmt.Sprintf(`{"title":"subject %04d"}`, i))})
	}
	suite.Require().NoError(suite.DB.CreateInBatches(&subjects, 1000).Error)
	suite.Require().NoError(suite.DB.CreateInBatches(&matches, 1000).Error)
	suite.Require().NoError(suite.DB.Create(&effectors.EffectHistory{
		EffectID: effect.ID, Generation: 1, Transition: "activated", State: "active",
		Entered: datatypes.NewJSONSlice(ids), Left: datatypes.NewJSONSlice([]string{}), At: now,
	}).Error)

	rec := suite.do("GET", "/api/effects/"+effect.ID.String(), nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.T().Logf("GET one effect of 5000 subjects: %d bytes", rec.Body.Len())
	suite.Less(rec.Body.Len(), 64<<10, "GET one: %d bytes", rec.Body.Len())
	got := decodeData[effectResponse](suite, rec)
	suite.Equal(int64(5000), got.SubjectsTotal)
	suite.Equal(int64(5000), got.DocumentChangesTotal.Entered)

	rec = suite.do("GET", "/api/effects/"+effect.ID.String()+"/history", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	suite.T().Logf("its history: %d bytes", rec.Body.Len())
	suite.Less(rec.Body.Len(), 16<<10, "history: %d bytes", rec.Body.Len())
}
