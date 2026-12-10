package memguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

// safeExitHelper marks the second copy of the test binary that calls SafeExit.
const safeExitHelper = "MEMGUARD_TEST_SAFE_EXIT_HELPER"

// TestSafeExit checks that SafeExit ends the process with the status it is
// given, after destroying live buffers of every kind without complaint: a
// mutable one, a frozen one, and the session key behind an enclave. It runs in
// a second copy of the test binary because it ends the process.
//
// What cannot be observed from outside is the wipe itself: the memory is gone
// with the process. The helper therefore only shows that SafeExit gets through
// the destruction and reaches the exit.
func TestSafeExit(t *testing.T) {
	if os.Getenv(safeExitHelper) == "1" {
		mutable := NewBuffer(32)
		mutable.Copy([]byte("yellow submarine"))
		frozen := NewBufferFromBytes([]byte("another secret"))
		enclave := NewEnclave([]byte("a third secret"))
		if !mutable.IsAlive() || !frozen.IsAlive() || enclave == nil {
			fmt.Println("setup failed")
			os.Exit(3)
		}

		fmt.Println("CALLING SAFEEXIT")
		SafeExit(7)
		fmt.Println("SAFEEXIT RETURNED")
		os.Exit(4)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSafeExit$", "-test.count=1")
	helper.Env = append(os.Environ(), safeExitHelper+"=1")
	output, err := helper.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the helper did not finish within 30 seconds\n%s", output)
	}

	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("the helper ended with %v, want exit status 7\n%s", err, output)
	}
	if exit.ExitCode() != 7 {
		t.Errorf("exit status = %d, want 7\n%s", exit.ExitCode(), output)
	}
	if !bytes.Contains(output, []byte("CALLING SAFEEXIT")) || bytes.Contains(output, []byte("SAFEEXIT RETURNED")) {
		t.Errorf("unexpected helper output\n%s", output)
	}
	if bytes.Contains(output, []byte("WARNING")) || bytes.Contains(output, []byte("panic")) {
		t.Errorf("SafeExit reported a problem while destroying buffers\n%s", output)
	}
}
