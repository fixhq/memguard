package x01

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fixhq/memguard"
	"lukechampine.com/frand"
)

// Each worker holds at most two LockedBuffers at a time (the opened data and a
// view of the session key), so the number of workers bounds how much memory is
// locked at once. Four keeps the example inside a 64 KiB locked-memory limit
// on a system with 4 KiB pages.
const workers = 4

// How long to wait, once the context is done, for opens that are still in
// flight. An open takes well under a millisecond, so anything still running
// after this long is stuck.
const settleTime = 10 * time.Second

/*
OpenEnclave opens a set of ten enclaves from several goroutines at once, as fast as it can, until ctx is done. It returns how many opens completed and the first error it met.

It is the reproduction for an upstream issue about crashes and hangs when many goroutines open enclaves concurrently. An error means an open failed, returned the wrong data, or was still blocked after the context ended.
*/
func OpenEnclave(ctx context.Context) (opens int64, err error) {
	n := 10
	data := make([][]byte, n)
	enclaves := make([]*memguard.Enclave, n)
	for i := range data {
		data[i] = make([]byte, 32)
		buf := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return 0, fmt.Errorf("failed to read random data: %w", err)
		}
		copy(data[i], buf)
		enclaves[i] = memguard.NewEnclave(buf)
	}

	var (
		completed atomic.Int64
		firstErr  error
		errOnce   sync.Once
		running   sync.WaitGroup
	)
	for range workers {
		running.Add(1)
		go func() {
			defer running.Done()
			for ctx.Err() == nil {
				j := frand.Intn(n)
				if err := openVerify(enclaves[j], data[j]); err != nil {
					errOnce.Do(func() { firstErr = fmt.Errorf("enclave %d: %w", j, err) })
					return
				}
				completed.Add(1)
			}
		}()
	}

	<-ctx.Done()

	// Every worker should now finish the open it is in and return. One that
	// does not is blocked inside the library.
	settled := make(chan struct{})
	go func() {
		running.Wait()
		close(settled)
	}()
	select {
	case <-settled:
	case <-time.After(settleTime):
		return completed.Load(), fmt.Errorf("workers were still blocked in Open %v after the context ended", settleTime)
	}

	return completed.Load(), firstErr
}

func openVerify(lock *memguard.Enclave, exp []byte) error {
	lb, err := lock.Open()
	if err != nil {
		return err
	}
	defer lb.Destroy()
	if !bytes.Equal(lb.Bytes(), exp) {
		// The contents are deliberately not printed: they are the secret.
		return errors.New("opened data does not match what was sealed")
	}
	return nil
}
