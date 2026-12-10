package memguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

// tracingHelper marks the second copy of the test binary that makes the call.
const tracingHelper = "MEMGUARD_TEST_DISABLE_TRACING_HELPER"

// tracingSupported reports whether this platform has an implementation. It
// mirrors the build constraints in memcall.
func tracingSupported() bool {
	switch runtime.GOOS {
	case "linux", "android", "darwin", "ios":
		return true
	case "freebsd":
		return runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" || runtime.GOARCH == "riscv64"
	default:
		return false
	}
}

// TestDisableTracing checks what DisableTracing returns: nil where the
// platform has an implementation, ErrTracingUnsupported where it does not.
//
// The call runs in a second copy of the test binary. On macOS it cannot be
// undone and ends a process that is being debugged, and on every platform it
// would stop a debugger attaching to the tests.
//
// What the call achieves is checked where the kernel reports it: see
// TestDisableTracingMakesProcessUndumpable for Linux. memcall's own tests
// cover FreeBSD. macOS does not report the setting.
func TestDisableTracing(t *testing.T) {
	if os.Getenv(tracingHelper) == "1" {
		err := DisableTracing()
		switch {
		case err == nil:
			fmt.Println("RESULT: nil")
		case errors.Is(err, ErrTracingUnsupported):
			fmt.Println("RESULT: unsupported")
		default:
			fmt.Println("RESULT: error:", err)
		}

		// A second call must give the same answer.
		if again := DisableTracing(); (again == nil) != (err == nil) {
			fmt.Println("SECOND CALL DIFFERED:", again)
		}
		os.Exit(0)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDisableTracing$", "-test.count=1")
	helper.Env = append(os.Environ(), tracingHelper+"=1")
	output, err := helper.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the helper did not finish within 30 seconds\n%s", output)
	}
	if err != nil {
		t.Fatalf("the helper ended with %v\n%s", err, output)
	}

	want := "RESULT: unsupported"
	if tracingSupported() {
		want = "RESULT: nil"
	}
	if !bytes.Contains(output, []byte(want)) {
		t.Errorf("on %s/%s the helper did not report %q\n%s", runtime.GOOS, runtime.GOARCH, want, output)
	}
	if bytes.Contains(output, []byte("SECOND CALL DIFFERED")) {
		t.Errorf("a second call gave a different answer\n%s", output)
	}
}
