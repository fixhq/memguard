//go:build linux

package x02

import (
	"fmt"

	"github.com/fixhq/memguard"
	"golang.org/x/sys/unix"
)

/*
POC seals a key, then forbids the process from locking any more memory, then opens the key. Opening needs a new locked buffer, so it cannot succeed.

It is the reproduction for an upstream issue in which this sequence left the process hung. The expected outcome now is a panic carrying the kernel's refusal, after the session has been purged.

Only the soft limit is lowered. The hard limit is left alone so that the caller can put the soft limit back.
*/
func POC() {
	key := memguard.NewEnclaveRandom(32)

	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		panic(fmt.Errorf("error reading memlock rlimit: %w", err))
	}
	limit.Cur = 0
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		panic(fmt.Errorf("error lowering memlock rlimit: %w", err))
	}

	keyBytes, err := key.Open()
	if err != nil {
		panic(err)
	}
	defer keyBytes.Destroy()
}
