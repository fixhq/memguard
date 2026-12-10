//go:build linux

package x02

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// mayLockWithoutLimit reports whether this process holds CAP_IPC_LOCK, which
// exempts it from the locked-memory limit. Root usually does.
func mayLockWithoutLimit(t *testing.T) bool {
	t.Helper()
	const capIPCLock = 14

	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read /proc/self/status: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		value, found := strings.CutPrefix(line, "CapEff:")
		if !found {
			continue
		}
		effective, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		return effective&(1<<capIPCLock) != 0
	}
	t.Fatal("no CapEff line in /proc/self/status")
	return false
}

// TestPOC runs the reproduction and requires the outcome the library promises:
// a prompt panic that carries the kernel's refusal to lock memory. A return
// without a panic, a panic about something else, and a hang all fail the test.
func TestPOC(t *testing.T) {
	if mayLockWithoutLimit(t) {
		t.Skip("this process holds CAP_IPC_LOCK, so the locked-memory limit does not apply to it and the failure cannot be provoked")
	}

	var original unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &original); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &original); err != nil {
			t.Errorf("restore the locked-memory limit: %v", err)
		}
	})

	outcome := make(chan any, 1)
	go func() {
		defer func() { outcome <- recover() }()
		POC()
	}()

	select {
	case recovered := <-outcome:
		if recovered == nil {
			t.Fatal("POC returned, want a panic: opening an enclave cannot work when no memory can be locked")
		}
		if message := fmt.Sprint(recovered); !strings.Contains(message, "could not acquire lock") {
			t.Errorf("POC panicked with %q, want memcall's lock error", message)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("POC hung: no return and no panic within 20 seconds")
	}
}
