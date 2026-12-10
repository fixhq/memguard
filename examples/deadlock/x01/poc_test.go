package x01

import (
	"context"
	"testing"
	"time"
)

// Long enough for tens of thousands of opens, short enough to run with every
// test run.
const duration = 2 * time.Second

// TestOpenEnclaveConcurrently runs the reproduction and requires that every
// open returned the right data, that some opens completed, and that none was
// left blocked.
//
// If the kernel refuses to lock memory part-way through, memguard purges the
// session and panics, which ends the test binary with that message. That is
// the library's documented behavior, not a hang; the hang this example was
// written about is tested directly by TestLockFailurePanicsInsteadOfHanging in
// the package root.
func TestOpenEnclaveConcurrently(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()

	opens, err := OpenEnclave(ctx)
	if err != nil {
		t.Fatalf("after %d opens: %v", opens, err)
	}
	if opens == 0 {
		t.Fatal("no open completed")
	}
	t.Logf("%d opens completed in %v", opens, duration)
}
