package worker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/effector"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errorWorker returns err from Work.
type errorWorker struct {
	river.WorkerDefaults[effector.VerifyArgs]
	err error
}

func (w errorWorker) Work(context.Context, *river.Job[effector.VerifyArgs]) error { return w.err }

func (w errorWorker) Timeout(*river.Job[effector.VerifyArgs]) time.Duration { return 7 * time.Second }

func TestStorableErrors(t *testing.T) {
	work := func(err error) error {
		w := storableErrors[effector.VerifyArgs]{Worker: errorWorker{err: err}}
		return w.Work(context.Background(), &river.Job[effector.VerifyArgs]{})
	}

	assert.NoError(t, work(nil))

	// Text from the agent: NUL dropped, invalid UTF-8 replaced, the cause still matches.
	err := work(fmt.Errorf("%w: agent answered 400: bad\x00request \xff", effector.ErrVerifyFailed))
	require.Error(t, err)
	assert.Equal(t, "effector verification failed: agent answered 400: badrequest \uFFFD", err.Error())
	assert.ErrorIs(t, err, effector.ErrVerifyFailed)

	// Long text is cut.
	err = work(errors.New(strings.Repeat("x", 3*maxJobErrorBytes)))
	assert.Len(t, err.Error(), maxJobErrorBytes)

	// A storable error is returned as it is.
	plain := errors.New("agent answered 503")
	assert.Same(t, plain, work(plain))

	// River still sees a snooze (errors.As) behind a sanitised wrapper.
	err = work(fmt.Errorf("wait\x00: %w", river.JobSnooze(time.Minute)))
	var snooze *river.JobSnoozeError
	require.True(t, errors.As(err, &snooze), "got %v", err)
	assert.Equal(t, time.Minute, snooze.Duration)

	// The wrapped worker's other methods are kept.
	w := storableErrors[effector.VerifyArgs]{Worker: errorWorker{}}
	assert.Equal(t, 7*time.Second, w.Timeout(&river.Job[effector.VerifyArgs]{}))
}
