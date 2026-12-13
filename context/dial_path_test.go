package context

import (
	"context"
	"testing"
	"time"
)

func TestGroupDialExcludesLocalWaitPerAttempt(t *testing.T) {
	var d DialPath
	ctx := context.Background()
	d.Attempt(ctx)
	original := d.attempt
	d.ExcludeLocalWait(200 * time.Millisecond)
	if delta := d.attempt.Sub(original); delta != 200*time.Millisecond {
		t.Fatal(delta)
	}
	now := time.Now()
	d.Attempt(ctx)
	if d.attempt.Before(now) || d.attempt.After(time.Now()) {
		t.Fatal("offset carried into retry")
	}
}
