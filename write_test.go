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

	"github.com/fixhq/memguard/core"
)

// refusedWriteCase names the case a second copy of the test binary runs.
const refusedWriteCase = "MEMGUARD_TEST_REFUSED_WRITE_CASE"

// refusedWriteCases are writes that must not reach the buffer's memory. Each
// must end in a panic carrying want, after the session has been purged.
var refusedWriteCases = []struct {
	write  func(b *LockedBuffer)
	want   error
	name   string
	frozen bool
}{
	{name: "Copy to a frozen buffer", frozen: true, want: core.ErrBufferImmutable, write: func(b *LockedBuffer) { b.Copy([]byte("x")) }},
	{name: "CopyAt to a frozen buffer", frozen: true, want: core.ErrBufferImmutable, write: func(b *LockedBuffer) { b.CopyAt(4, []byte("x")) }},
	{name: "Move to a frozen buffer", frozen: true, want: core.ErrBufferImmutable, write: func(b *LockedBuffer) { b.Move([]byte("x")) }},
	{name: "MoveAt to a frozen buffer", frozen: true, want: core.ErrBufferImmutable, write: func(b *LockedBuffer) { b.MoveAt(4, []byte("x")) }},
	{name: "Wipe of a frozen buffer", frozen: true, want: core.ErrBufferImmutable, write: func(b *LockedBuffer) { b.Wipe() }},
	{name: "Scramble of a frozen buffer", frozen: true, want: core.ErrBufferImmutable, write: func(b *LockedBuffer) { b.Scramble() }},
	{name: "CopyAt before the start", frozen: false, want: core.ErrInvalidOffset, write: func(b *LockedBuffer) { b.CopyAt(-1, []byte("x")) }},
	{name: "CopyAt past the end", frozen: false, want: core.ErrInvalidOffset, write: func(b *LockedBuffer) { b.CopyAt(17, []byte("x")) }},
	{name: "MoveAt before the start", frozen: false, want: core.ErrInvalidOffset, write: func(b *LockedBuffer) { b.MoveAt(-1, []byte("x")) }},
	{name: "MoveAt past the end", frozen: false, want: core.ErrInvalidOffset, write: func(b *LockedBuffer) { b.MoveAt(17, []byte("x")) }},
}

// runRefusedWrite makes one refused write and reports what happened on
// standard output. A fault in place of a panic ends the process before it can
// report anything.
func runRefusedWrite(name string) {
	for _, tc := range refusedWriteCases {
		if tc.name != name {
			continue
		}

		bystander := NewBufferFromBytes([]byte("another secret"))
		target := NewBuffer(16)
		target.Copy([]byte("yellow submarine"))
		if tc.frozen {
			target.Freeze()
		}

		func() {
			defer func() {
				recovered := recover()
				err, isError := recovered.(error)
				switch {
				case recovered == nil:
					fmt.Println("RETURNED WITHOUT A PANIC")
				case !isError || !errors.Is(err, tc.want):
					fmt.Println("PANICKED WITH SOMETHING ELSE:", recovered)
				default:
					fmt.Println("PANICKED WITH THE EXPECTED ERROR")
				}
			}()
			tc.write(target)
		}()

		if bystander.IsAlive() || target.IsAlive() {
			fmt.Println("BUFFERS SURVIVED: the session was not purged")
		} else {
			fmt.Println("SESSION PURGED")
		}
		os.Exit(0)
	}
	fmt.Println("unknown case:", name)
	os.Exit(3)
}

// TestRefusedWritesPanicCleanly checks that a write to a frozen buffer, or at
// an offset outside the data, purges the session and panics with a named
// error.
//
// A write to a frozen buffer used to go straight to read-only memory. That is
// a fatal fault: the process ends at once, nothing can recover it, and nothing
// is wiped first. Each case runs in a second copy of the test binary so that a
// fault, or the purge, cannot take the other tests with it.
func TestRefusedWritesPanicCleanly(t *testing.T) {
	if name := os.Getenv(refusedWriteCase); name != "" {
		runRefusedWrite(name)
		return
	}

	for _, tc := range refusedWriteCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRefusedWritesPanicCleanly$", "-test.count=1")
			helper.Env = append(os.Environ(), refusedWriteCase+"="+tc.name)
			output, err := helper.CombinedOutput()

			if ctx.Err() != nil {
				t.Fatalf("the helper did not finish within 30 seconds\n%s", output)
			}
			if err != nil {
				t.Fatalf("the helper ended with %v, want a clean exit after a recovered panic\n%s", err, output)
			}
			for _, want := range []string{"PANICKED WITH THE EXPECTED ERROR", "SESSION PURGED"} {
				if !bytes.Contains(output, []byte(want)) {
					t.Errorf("output does not contain %q\n%s", want, output)
				}
			}
		})
	}
}

// TestWritesThatAreAllowed checks the writes that must still work: to a
// mutable buffer, at the last valid offset, and to a destroyed buffer, which is
// left alone without a panic.
func TestWritesThatAreAllowed(t *testing.T) {
	b := NewBuffer(16)
	defer b.Destroy()

	b.Copy([]byte("yellow submarine"))
	b.CopyAt(7, []byte("SUBMARINE"))
	if !bytes.Equal(b.Bytes(), []byte("yellow SUBMARINE")) {
		t.Errorf("after CopyAt the buffer holds %q", b.Bytes())
	}

	// An offset equal to the length is the end of the data: nothing to write.
	b.CopyAt(16, []byte("x"))
	b.MoveAt(16, []byte("x"))
	if !bytes.Equal(b.Bytes(), []byte("yellow SUBMARINE")) {
		t.Errorf("a write at the end changed the buffer to %q", b.Bytes())
	}

	source := []byte("0123456789abcdef")
	b.Move(source)
	if !bytes.Equal(b.Bytes(), []byte("0123456789abcdef")) {
		t.Errorf("after Move the buffer holds %q", b.Bytes())
	}
	if !bytes.Equal(source, make([]byte, 16)) {
		t.Error("Move did not wipe its source")
	}

	b.Wipe()
	if !bytes.Equal(b.Bytes(), make([]byte, 16)) {
		t.Error("Wipe did not zero the buffer")
	}

	// A frozen buffer becomes writable again once melted.
	b.Freeze()
	b.Melt()
	b.Copy([]byte("melted"))
	if !bytes.HasPrefix(b.Bytes(), []byte("melted")) {
		t.Errorf("after Melt and Copy the buffer holds %q", b.Bytes())
	}

	// Writes to a destroyed buffer, even a frozen one or at a bad offset, do
	// nothing. Move leaves its source alone in that case.
	gone := NewBufferFromBytes([]byte("yellow submarine"))
	gone.Destroy()
	kept := []byte("kept")
	gone.Copy([]byte("x"))
	gone.CopyAt(99, []byte("x"))
	gone.Move(kept)
	gone.MoveAt(-1, kept)
	gone.Wipe()
	if !bytes.Equal(kept, []byte("kept")) {
		t.Error("Move into a destroyed buffer wiped its source")
	}
}
