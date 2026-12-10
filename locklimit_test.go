//go:build darwin || freebsd || linux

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

	"github.com/fixhq/memcall"
	"golang.org/x/sys/unix"
)

// lockLimitScenario names the scenario a second copy of the test binary runs.
const lockLimitScenario = "MEMGUARD_TEST_LOCK_LIMIT_SCENARIO"

// lockLimitReturned is printed by a scenario that came back from the call that
// should have panicked.
const lockLimitReturned = "SCENARIO RETURNED WITHOUT A PANIC"

// forbidLocking sets this process's locked-memory limit to zero, so the next
// attempt to lock memory fails. Memory that is already locked stays locked.
func forbidLocking() error {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		return err
	}
	limit.Cur = 0
	return unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit)
}

// lockingCanBeForbidden reports whether a zero limit stops this process locking
// memory. It does not for a process that is exempt from the limit, such as
// root on Linux. It restores the limit before returning.
func lockingCanBeForbidden(t *testing.T) bool {
	t.Helper()

	var original unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &original); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	defer func() {
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &original); err != nil {
			t.Errorf("restore the locked-memory limit: %v", err)
		}
	}()

	page, err := memcall.Alloc(os.Getpagesize())
	if err != nil {
		t.Fatalf("memcall.Alloc: %v", err)
	}
	defer func() { _ = memcall.Free(page) }()

	if err := forbidLocking(); err != nil {
		t.Fatalf("lower the locked-memory limit: %v", err)
	}
	return memcall.Lock(page) != nil
}

// runLockLimitScenario sets up some session state, forbids further locking,
// and makes one more call that needs to lock memory. The call must panic. If
// it returns, the scenario says so and exits cleanly, which the parent test
// treats as a failure.
func runLockLimitScenario(scenario string) {
	must := func(err error) {
		if err != nil {
			fmt.Println("scenario setup failed:", err)
			os.Exit(3)
		}
	}

	switch scenario {
	case "first enclave":
		// Nothing exists yet, so the session key itself cannot be created.
		must(forbidLocking())
		NewEnclave([]byte("a secret"))
	case "later enclave":
		// The session key exists. The buffer it is copied into cannot be locked.
		NewEnclave([]byte("a first secret"))
		must(forbidLocking())
		NewEnclave([]byte("a second secret"))
	case "seal a buffer":
		// The buffer exists and is locked, and sealing it holds its lock while
		// the session key is created.
		buffer := NewBufferFromBytes([]byte("a secret"))
		must(forbidLocking())
		buffer.Seal()
	case "open an enclave":
		// The enclave exists. The buffer it is decrypted into cannot be locked.
		enclave := NewEnclave([]byte("a secret"))
		must(forbidLocking())
		_, _ = enclave.Open()
	default:
		fmt.Println("unknown scenario:", scenario)
		os.Exit(3)
	}

	fmt.Println(lockLimitReturned)
	os.Exit(0)
}

// TestLockFailurePanicsInsteadOfHanging checks that when the kernel refuses to
// lock memory in the middle of an enclave operation, the process purges and
// panics promptly.
//
// It used to hang forever in two of these scenarios. A failed lock panics
// through a purge, and the purge takes the key mutex, the session key's lock
// and every buffer's lock. The code that failed was already holding one of
// them.
//
// Each scenario runs in a second copy of the test binary, with a time limit,
// because the failure is a hang and the fix ends in a process-wide purge.
func TestLockFailurePanicsInsteadOfHanging(t *testing.T) {
	if scenario := os.Getenv(lockLimitScenario); scenario != "" {
		runLockLimitScenario(scenario)
		return
	}

	if !lockingCanBeForbidden(t) {
		t.Skip("this process may lock memory whatever its limit (for example root on Linux), so a failed lock cannot be provoked")
	}

	for _, scenario := range []string{"first enclave", "later enclave", "seal a buffer", "open an enclave"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLockFailurePanicsInsteadOfHanging$", "-test.count=1")
			helper.Env = append(os.Environ(), lockLimitScenario+"="+scenario)
			output, err := helper.CombinedOutput()

			if ctx.Err() != nil {
				t.Fatalf("the process hung: no panic and no return within 20 seconds\n%s", output)
			}
			if bytes.Contains(output, []byte(lockLimitReturned)) {
				t.Fatalf("the call returned, want a panic\n%s", output)
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("the process ended with %v, want a panic\n%s", err, output)
			}
			if !bytes.Contains(output, []byte("panic: ")) || !bytes.Contains(output, []byte("could not acquire lock")) {
				t.Errorf("the process failed without memcall's lock error in a panic\n%s", output)
			}
		})
	}
}
