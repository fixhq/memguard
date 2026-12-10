package x01

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

const duration = 10 * time.Second

func TestPanicsPoC(t *testing.T) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	ctx, cancel := context.WithTimeout(context.Background(), duration)
	go func() {
		<-sigs
		cancel()
	}()
	OpenEnclave(ctx)
}

// This test has no assertions: it fails only if a goroutine panics while the
// enclaves are being opened. The crash traces from the upstream issue that used
// to be pasted below named packages and line numbers that do not exist in this
// fork, and quoted error text that memcall no longer produces, so they were
// removed. The hang the issue describes is fixed and has its own test,
// TestLockFailurePanicsInsteadOfHanging in the package root.
