package worker

import (
	"context"

	"github.com/compliance-framework/api/internal/service/relational/effectors"
	"github.com/riverqueue/river"
)

// maxJobErrorBytes bounds the text of an error an effector or rules job returns to River.
const maxJobErrorBytes = 2048

// storableError is an error with storable text. River keeps a job's errors in a jsonb column
// and Postgres rejects a NUL there (22P05). River then retries the whole completion batch,
// with every other job completed in it, without end. An agent's answer, a transport error or a
// certificate's names are text from outside CCF that can hold one. Unwrap keeps errors.Is and
// errors.As working, River's snooze and cancel included.
type storableError struct {
	err error
	msg string
}

func (e *storableError) Error() string { return e.msg }
func (e *storableError) Unwrap() error { return e.err }

// storable returns err with storable text: as it is when its text already is, otherwise
// wrapped with the text made storable (effectors.StorableText).
func storable(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if safe := effectors.StorableText(msg, maxJobErrorBytes); safe != msg {
		return &storableError{err: err, msg: safe}
	}
	return err
}

// storableErrors is a worker whose errors are made storable before River records them.
type storableErrors[T river.JobArgs] struct {
	river.Worker[T]
}

// Work implements river.Worker.
func (w storableErrors[T]) Work(ctx context.Context, job *river.Job[T]) error {
	return storable(w.Worker.Work(ctx, job))
}

// addEffectorWorker registers an effector or rules worker, with storable errors.
func addEffectorWorker[T river.JobArgs](workers *river.Workers, worker river.Worker[T]) {
	river.AddWorker(workers, storableErrors[T]{Worker: worker})
}
