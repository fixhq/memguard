package core

import (
	"bytes"
	"testing"
	"unsafe"

	"github.com/fixhq/memcall"
)

func TestNewBuffer(t *testing.T) {
	// Check the error case with zero length.
	b, err := NewBuffer(0)
	if err != ErrNullBuffer {
		t.Error("expected ErrNullBuffer; got", err)
	}
	if b != nil {
		t.Error("expected nil buffer; got", b)
	}

	// Check the error case with negative length.
	b, err = NewBuffer(-1)
	if err != ErrNullBuffer {
		t.Error("expected ErrNullBuffer; got", err)
	}
	if b != nil {
		t.Error("expected nil buffer; got", b)
	}

	// Test normal execution.
	b, err = NewBuffer(32)
	if err != nil {
		t.Fatal("expected nil err; got", err)
	}
	if !b.alive {
		t.Error("did not expect destroyed buffer")
	}
	if len(b.Data()) != 32 || cap(b.Data()) != 32 {
		t.Errorf("buffer has invalid length (%d) or capacity (%d)", len(b.Data()), cap(b.Data()))
	}
	if !b.mutable {
		t.Error("buffer is not marked mutable")
	}
	if len(b.memory) != roundToPageSize(32)+(2*pageSize) {
		t.Error("allocated incorrect length of memory")
	}
	if !bytes.Equal(b.Data(), make([]byte, 32)) {
		t.Error("container is not zero-filled")
	}

	// Check if the buffer was added to the buffers list.
	if !buffers.exists(b) {
		t.Error("buffer not in buffers list")
	}

	// Destroy the buffer.
	b.Destroy()
}

func TestLotsOfAllocs(t *testing.T) {
	for i := 1; i <= 16385; i++ {
		b, err := NewBuffer(i)
		if err != nil {
			t.Fatal(err)
		}
		if !b.alive || !b.mutable {
			t.Error("invalid metadata")
		}
		if len(b.data) != i {
			t.Error("invalid data length")
		}
		expectedInnerLen := roundToPageSize(i)
		if expectedInnerLen == i {
			expectedInnerLen += pageSize
		}
		if len(b.memory) != expectedInnerLen+2*pageSize {
			t.Error("memory length invalid")
		}
		if len(b.preguard) != pageSize || len(b.postguard) != pageSize {
			t.Error("guard pages length invalid")
		}
		if len(b.canary) != len(b.inner)-i {
			t.Error("canary length invalid")
		}
		if len(b.inner)%pageSize != 0 {
			t.Error("inner length is not multiple of page size")
		}
		for j := range b.data {
			b.data[j] = 1
		}
		for j := range b.data {
			if b.data[j] != 1 {
				t.Error("region rw test failed")
			}
		}
		b.Destroy()
	}
}

func TestData(t *testing.T) {
	b, err := NewBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	datasegm := b.data
	datameth := b.Data()

	// Check for naive equality.
	if !bytes.Equal(datasegm, datameth) {
		t.Error("naive equality check failed")
	}

	// Modify and check if the change was reflected in both.
	datameth[0] = 1
	datameth[31] = 1
	if !bytes.Equal(datasegm, datameth) {
		t.Error("modified equality check failed")
	}

	// Do a deep comparison.
	if uintptr(unsafe.Pointer(&datameth[0])) != uintptr(unsafe.Pointer(&datasegm[0])) {
		t.Error("pointer values differ")
	}
	if len(datameth) != len(datasegm) || cap(datameth) != cap(datasegm) {
		t.Error("length or capacity values differ")
	}

	b.Destroy()
	if b.Data() != nil {
		t.Error("expected nil data slice for destroyed buffer")
	}
}

func TestBufferState(t *testing.T) {
	b, err := NewBuffer(32)
	if err != nil {
		t.Fatal("expected nil err; got", err)
	}

	if b.Mutable() != true {
		t.Error("state mismatch: mutability")
	}

	if b.Alive() != true {
		t.Error("state mismatch: alive")
	}

	b.Freeze()

	if b.Mutable() != false {
		t.Error("state mismatch: mutability")
	}

	if b.Alive() != true {
		t.Error("state mismatch: alive")
	}

	b.Melt()

	if b.Mutable() != true {
		t.Error("state mismatch: mutability")
	}

	if b.Alive() != true {
		t.Error("state mismatch: alive")
	}

	b.Destroy()

	if b.Mutable() != false {
		t.Error("state mismatch: mutability")
	}

	if b.Alive() != false {
		t.Error("state mismatch: alive")
	}
}

func TestDestroy(t *testing.T) {
	// Allocate a new buffer.
	b, err := NewBuffer(32)
	if err != nil {
		t.Fatal("expected nil err; got", err)
	}

	// Destroy it.
	b.Destroy()

	// Pick apart the destruction.
	if b.Data() != nil {
		t.Error("expected bytes buffer to be nil; got", b.Data())
	}
	if b.memory != nil {
		t.Error("expected memory to be nil; got", b.memory)
	}
	if b.mutable || b.alive {
		t.Error("buffer should be dead and immutable")
	}
	if b.preguard != nil || b.postguard != nil {
		t.Error("guard page slice references are not nil")
	}
	if b.inner != nil {
		t.Error("inner pages slice reference not nil")
	}
	if b.canary != nil {
		t.Error("canary slice reference not nil")
	}

	// Check if the buffer was removed from the buffers list.
	if buffers.exists(b) {
		t.Error("buffer is still in buffers list")
	}

	// Call destroy again to check idempotency.
	b.Destroy()

	// Verify that it didn't come back to life.
	if b.Data() != nil {
		t.Error("expected bytes buffer to be nil; got", b.Data())
	}
	if b.memory != nil {
		t.Error("expected memory to be nil; got", b.memory)
	}
	if b.mutable || b.alive {
		t.Error("buffer should be dead and immutable")
	}
	if b.preguard != nil || b.postguard != nil {
		t.Error("guard page slice references are not nil")
	}
	if b.inner != nil {
		t.Error("inner pages slice reference not nil")
	}
	if b.canary != nil {
		t.Error("canary slice reference not nil")
	}
}

func TestBufferList(t *testing.T) {
	// Create a new BufferList for testing with.
	l := new(bufferList)

	// Create some example buffers to test with.
	a := new(Buffer)
	b := new(Buffer)

	// Check what Exists is saying.
	if l.exists(a) || l.exists(b) {
		t.Error("list is empty yet contains buffers?!")
	}

	// Add our two buffers to the list.
	l.add(a)
	if len(l.list) != 1 || l.list[0] != a {
		t.Error("buffer was not added correctly")
	}
	l.add(b)
	if len(l.list) != 2 || l.list[1] != b {
		t.Error("buffer was not added correctly")
	}

	// Now check that they exist.
	if !l.exists(a) || !l.exists(b) {
		t.Error("expected buffers to be in list")
	}

	// Remove the buffers from the list.
	l.remove(a)
	if len(l.list) != 1 || l.list[0] != b {
		t.Error("buffer was not removed correctly")
	}
	l.remove(b)
	if len(l.list) != 0 {
		t.Error("item was not removed correctly")
	}

	// Check what exists is saying now.
	if l.exists(a) || l.exists(b) {
		t.Error("list is empty yet contains buffers?!")
	}

	// Add the buffers again to test Empty.
	l.add(a)
	l.add(b)
	bufs := l.flush()
	if l.list != nil {
		t.Error("list was not nullified")
	}
	if len(bufs) != 2 || bufs[0] != a || bufs[1] != b {
		t.Error("buffers dump incorrect")
	}

	// Try appending again.
	l.add(a)
	if !l.exists(a) || l.exists(b) {
		t.Error("list is in invalid state")
	}
	l.remove(a)
}

// TestModify checks the gate in front of every write to a Buffer's data: it
// reaches the data only for a live, mutable Buffer and an offset inside the
// data, and reports the reason otherwise without calling the writer.
func TestModify(t *testing.T) {
	b, err := NewBuffer(8)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	copy(b.Data(), "abcdefgh")

	called := false
	record := func(dst []byte) { called = true }

	for _, tc := range []struct {
		want    error
		name    string
		offset  int
		wantLen int
		frozen  bool
	}{
		{name: "start", offset: 0, wantLen: 8},
		{name: "middle", offset: 3, wantLen: 5},
		{name: "last byte", offset: 7, wantLen: 1},
		{name: "end of the data", offset: 8, wantLen: 0},
		{name: "negative offset", offset: -1, want: ErrInvalidOffset},
		{name: "one past the end", offset: 9, want: ErrInvalidOffset},
		{name: "frozen", offset: 0, frozen: true, want: ErrBufferImmutable},
		{name: "frozen, bad offset", offset: 99, frozen: true, want: ErrBufferImmutable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.frozen {
				b.Freeze()
				defer b.Melt()
			}

			gotLen := -1
			err := b.modify(tc.offset, func(dst []byte) { gotLen = len(dst) })
			if err != tc.want {
				t.Fatalf("modify(%d) = %v, want %v", tc.offset, err, tc.want)
			}
			if tc.want != nil {
				if gotLen != -1 {
					t.Error("the writer was called for a refused write")
				}
				return
			}
			if gotLen != tc.wantLen {
				t.Errorf("the writer got %d bytes, want %d", gotLen, tc.wantLen)
			}
		})
	}

	if string(b.Data()) != "abcdefgh" {
		t.Errorf("the data changed to %q", b.Data())
	}

	// A destroyed Buffer is left alone: no error, and the writer is not called.
	gone, err := NewBuffer(8)
	if err != nil {
		t.Fatal(err)
	}
	gone.Destroy()
	if err := gone.modify(0, record); err != nil {
		t.Errorf("modify on a destroyed Buffer = %v, want nil", err)
	}
	if err := gone.modify(99, record); err != nil {
		t.Errorf("modify on a destroyed Buffer at a bad offset = %v, want nil", err)
	}
	if called {
		t.Error("the writer was called for a destroyed Buffer")
	}
}

// TestDestroyDoesNotNeedPagesLocked checks that a Buffer can be destroyed when
// its pages are not locked. That is the state a Buffer is left in when a first
// attempt to destroy it unlocked the pages and then failed to free them; the
// retry must still reach the free. memcall refuses to unlock pages that are not
// locked, so destroy must not ask it to.
func TestDestroyDoesNotNeedPagesLocked(t *testing.T) {
	b, err := NewBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	copy(b.Data(), "yellow submarine")

	// Put the Buffer in the state described above.
	if err := memcall.Unlock(b.inner); err != nil {
		t.Fatalf("memcall.Unlock: %v", err)
	}
	// Confirm the premise: a second Unlock is refused.
	if err := memcall.Unlock(b.inner); err == nil || err.Error() != memcall.ErrNotLocked {
		t.Fatalf("second memcall.Unlock = %v, want %q", err, memcall.ErrNotLocked)
	}

	if err := b.discard(); err != nil {
		t.Fatalf("destroying a Buffer whose pages are not locked: %v", err)
	}
	if b.alive || b.memory != nil || b.Data() != nil {
		t.Error("the Buffer was not fully destroyed")
	}
	if buffers.exists(b) {
		t.Error("the Buffer is still on the list of live buffers")
	}

	// Destroying it again is still a no-op.
	if err := b.destroy(); err != nil {
		t.Errorf("destroying a destroyed Buffer: %v", err)
	}
}

// TestDestroyFrozenAndGuarded checks that destroy works from every protection
// state a live Buffer can be in, since it now relies on one Protect call and on
// Free for the rest.
func TestDestroyFrozenAndGuarded(t *testing.T) {
	for _, tc := range []struct {
		prepare func(b *Buffer)
		name    string
	}{
		{name: "mutable", prepare: func(b *Buffer) {}},
		{name: "frozen", prepare: func(b *Buffer) { b.Freeze() }},
		{name: "frozen then melted", prepare: func(b *Buffer) { b.Freeze(); b.Melt() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBuffer(32)
			if err != nil {
				t.Fatal(err)
			}
			tc.prepare(b)
			if err := b.discard(); err != nil {
				t.Fatalf("destroy: %v", err)
			}
			if b.alive || b.memory != nil {
				t.Error("the Buffer was not fully destroyed")
			}
		})
	}
}

// TestInner checks that Inner returns the whole pages between the guard pages:
// a whole number of pages, strictly larger than the data, with the data at its
// very end so that an overrun lands on the guard page.
func TestInner(t *testing.T) {
	for _, size := range []int{1, 32, pageSize - 1, pageSize, pageSize + 1} {
		b, err := NewBuffer(size)
		if err != nil {
			t.Fatal(err)
		}

		inner := b.Inner()
		// The smallest whole number of pages that holds the data and at least
		// one byte of canary in front of it.
		want := (size/pageSize + 1) * pageSize
		if len(inner) != want {
			t.Errorf("size %d: inner region is %d bytes, want %d", size, len(inner), want)
		}
		data := b.Data()
		if &inner[len(inner)-1] != &data[len(data)-1] {
			t.Errorf("size %d: the data does not end where the inner region ends", size)
		}

		b.Destroy()
		if b.Inner() != nil {
			t.Errorf("size %d: Inner is not nil after Destroy", size)
		}
	}
}
