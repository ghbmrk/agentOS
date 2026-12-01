package clock

import (
	"context"
	"errors"
	"time"
)

// REQ: TIM-1

// errRestricted and boxNow are the removed Guard.Now and ErrRestricted
// (TIM-1-interval-fu-c, #5751), kept only in tests that pin the guard's
// states with them: the box clock (the held time while held) from one
// check, refused while plain sources disagree. No caller reads time this
// way; every caller reads the interval.
var errRestricted = errors.New("clock test: plain sources disagree")

func boxNow(g *Guard, ctx context.Context) (time.Time, error) {
	now, s := g.refresh(ctx)
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if restricted(s) {
		return time.Time{}, errRestricted
	}
	return now, nil
}

// restricted is the removed Status.Restricted: a disagreement that no
// authenticated network time outranks.
func restricted(s Status) bool { return s.State == Disagree && !s.Authenticated }
