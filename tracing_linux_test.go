//go:build linux

package memguard

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDisableTracingMakesProcessUndumpable checks, in the kernel's own view,
// what DisableTracing achieves on Linux: the process is no longer dumpable,
// and the file that exposes its memory belongs to root. The test puts the
// setting back afterwards, which a process is allowed to do.
func TestDisableTracingMakesProcessUndumpable(t *testing.T) {
	dumpable := func() int {
		t.Helper()
		value, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil {
			t.Fatalf("prctl(PR_GET_DUMPABLE): %v", err)
		}
		return value
	}
	memFileOwner := func() uint32 {
		t.Helper()
		var stat unix.Stat_t
		if err := unix.Stat("/proc/self/mem", &stat); err != nil {
			t.Fatalf("stat /proc/self/mem: %v", err)
		}
		return stat.Uid
	}

	if got := dumpable(); got != 1 {
		t.Skipf("the process starts with dumpable = %d, not 1, so there is no change to observe", got)
	}
	self := uint32(os.Geteuid())
	if got := memFileOwner(); got != self {
		t.Fatalf("/proc/self/mem is owned by uid %d before the call, want this process's uid %d", got, self)
	}
	t.Cleanup(func() {
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
			t.Errorf("restore dumpable: %v", err)
		}
	})

	if err := DisableTracing(); err != nil {
		t.Fatalf("DisableTracing() = %v, want nil", err)
	}
	if got := dumpable(); got != 0 {
		t.Errorf("dumpable = %d after DisableTracing, want 0", got)
	}
	if got := memFileOwner(); got != 0 {
		t.Errorf("/proc/self/mem is owned by uid %d after DisableTracing, want root (0)", got)
	}
}
