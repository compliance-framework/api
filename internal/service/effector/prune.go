package effector

import (
	"context"
	"fmt"
	"time"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// PruneInstances deletes effector registrations (instances and the actions they
// registered) of instances not seen (heartbeat, else registration) since olderThan: the
// agent instance retention. It returns how many instances it deleted.
//
// It locks the stale instances first, judging staleness under the lock and skipping the ones
// another transaction holds, then deletes their actions and the instances: the order Register
// and DeleteAgentEffector take them in. A registration or heartbeat holding an instance keeps
// it, one that refreshed it before the lock isn't stale any more, and one waiting for it
// finds it gone and registers it again.
func PruneInstances(ctx context.Context, db *gorm.DB, olderThan time.Time) (int64, error) {
	var deleted int64
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var stale []effectors.AgentEffectorInstance
		if err := tx.Select("agent_id", "instance_id").
			Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).
			Where("COALESCE(heartbeat_at, registered_at) < ?", olderThan.UTC()).
			Order("agent_id, instance_id").
			Find(&stale).Error; err != nil {
			return err
		}
		for _, i := range stale {
			if err := tx.Where("agent_id = ? AND instance_id = ?", i.AgentID, i.InstanceID).Delete(&effectors.EffectorAction{}).Error; err != nil {
				return err
			}
			r := tx.Where("agent_id = ? AND instance_id = ?", i.AgentID, i.InstanceID).Delete(&effectors.AgentEffectorInstance{})
			if r.Error != nil {
				return r.Error
			}
			deleted += r.RowsAffected
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("prune effector instances: %w", err)
	}
	return deleted, nil
}
