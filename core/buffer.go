package core

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/fixhq/memcall"
)

var (
	buffers = new(bufferList)
)

// The memcall functions this package calls, held in variables so that a test
// can make one of them fail. A kernel refusing to protect or free memory is
// rare and cannot be provoked on demand, yet the code that handles it is where
// secrets get wiped when things go wrong, so it has to be testable.
var (
	memAlloc   = memcall.Alloc
	memLock    = memcall.Lock
	memProtect = memcall.Protect
	memFree    = memcall.Free
)

// ErrNullBuffer is returned when attempting to construct a buffer of size less than one.
var ErrNullBuffer = errors.New("<memguard::core::ErrNullBuffer> buffer size must be greater than zero")

// ErrBufferExpired is returned when attempting to perform an operation on or with a buffer that has been destroyed.
var ErrBufferExpired = errors.New("<memguard::core::ErrBufferExpired> buffer has been purged from memory and can no longer be used")

// ErrBufferImmutable is returned when attempting to write to an immutable buffer.
var ErrBufferImmutable = errors.New("<memguard::core::ErrBufferImmutable> buffer is immutable; melt it before writing")

// ErrInvalidOffset is returned when attempting to write to a buffer at an offset that is negative or past the end of its data.
var ErrInvalidOffset = errors.New("<memguard::core::ErrInvalidOffset> offset is outside the buffer's data")

/*
Buffer is a structure that holds raw sensitive data.

The number of Buffers that can exist at one time is limited by how much memory your system's kernel allows each process to mlock/VirtualLock. Therefore you should call DestroyBuffer on Buffers that you no longer need, ideally defering a Destroy call after creating a new one.
*/
type Buffer struct {
	data      []byte // Portion of memory holding the data
	memory    []byte // Entire allocated memory region
	preguard  []byte // Guard page addressed before the data
	inner     []byte // Inner region between the guard pages
	postguard []byte // Guard page addressed after the data
	canary    []byte // Value written behind data to detect spillage

	sync.RWMutex // Local mutex lock // TODO: this does not protect 'data' field

	alive   bool // Signals that destruction has not come
	mutable bool // Mutability state of underlying memory
}

/*
NewBuffer is a raw constructor for the Buffer object.

It returns ErrNullBuffer for a size less than one. Any other failure, such as the kernel refusing to lock the memory, purges the session and panics.

NewBuffer must not be called while holding the key mutex, a Coffer's lock or a Buffer's lock: the purge takes all three and would wait on the caller forever. Code that holds one of them uses newBuffer and passes the error up to a caller that holds none.
*/
func NewBuffer(size int) (*Buffer, error) {
	b, err := newBuffer(size)
	if err != nil && !errors.Is(err, ErrNullBuffer) {
		Panic(err)
	}
	return b, err
}

// newBuffer constructs a Buffer and reports every failure as an error. It never panics and never purges, so it is safe to call with a lock held. On failure nothing is left allocated.
func newBuffer(size int) (*Buffer, error) {
	var err error

	if size < 1 {
		return nil, ErrNullBuffer
	}

	b := new(Buffer)

	// Allocate the total needed memory.
	// Ensure innerLen > size so there is always space for a canary.
	innerLen := roundToPageSize(size)
	if innerLen == size {
		innerLen += pageSize
	}
	b.memory, err = memAlloc((2 * pageSize) + innerLen)
	if err != nil {
		return nil, err
	}
	if b.memory == nil {
		return nil, errors.New("<memguard::core> memcall.Alloc returned nil without error")
	}

	// From here on a failure must give the memory back. Free wipes, unlocks and unmaps it whatever state the pages are in. Its own error is dropped in favor of the one that caused the failure.
	release := func(cause error) (*Buffer, error) {
		_ = memFree(b.memory)
		return nil, cause
	}

	// Construct slice reference for data buffer.
	b.data = unsafe.Slice(&b.memory[pageSize+innerLen-size], size) // #nosec G103 -- safe: offset and size derived from validated allocation

	// Construct slice references for page sectors.
	b.preguard = unsafe.Slice(&b.memory[0], pageSize)                  // #nosec G103 -- safe: sub-slicing contiguous mmap'd region
	b.inner = unsafe.Slice(&b.memory[pageSize], innerLen)              // #nosec G103 -- safe: sub-slicing contiguous mmap'd region
	b.postguard = unsafe.Slice(&b.memory[pageSize+innerLen], pageSize) // #nosec G103 -- safe: sub-slicing contiguous mmap'd region

	// Construct slice reference for canary portion of inner page.
	b.canary = unsafe.Slice(&b.memory[pageSize], len(b.inner)-len(b.data)) // #nosec G103 -- safe: sub-slicing contiguous mmap'd region

	// Lock the pages that will hold sensitive data.
	if err := memLock(b.inner); err != nil {
		return release(err)
	}

	// Initialize the canary value and reference regions.
	if err := Scramble(b.canary); err != nil {
		return release(err)
	}
	Copy(b.preguard, b.canary)
	Copy(b.postguard, b.canary)

	// Make the guard pages inaccessible.
	if err := memProtect(b.preguard, memcall.NoAccess()); err != nil {
		return release(err)
	}
	if err := memProtect(b.postguard, memcall.NoAccess()); err != nil {
		return release(err)
	}

	// Set remaining properties
	b.alive = true
	b.mutable = true

	// Append the container to list of active buffers.
	buffers.add(b)

	// Return the created Buffer to the caller.
	return b, nil
}

// Data returns a byte slice representing the memory region containing the data.
func (b *Buffer) Data() []byte {
	return b.data
}

// Inner returns a byte slice representing the entire inner memory pages. This should NOT be used unless you have a specific need.
func (b *Buffer) Inner() []byte {
	return b.inner
}

// Freeze makes the underlying memory of a given buffer immutable. This will do nothing if the Buffer has been destroyed.
func (b *Buffer) Freeze() {
	if err := b.freeze(); err != nil {
		Panic(err)
	}
}

func (b *Buffer) freeze() error {
	b.Lock()
	defer b.Unlock()

	if !b.alive {
		return nil
	}

	if b.mutable {
		if err := memProtect(b.inner, memcall.ReadOnly()); err != nil {
			return err
		}
		b.mutable = false
	}

	return nil
}

// Melt makes the underlying memory of a given buffer mutable. This will do nothing if the Buffer has been destroyed.
func (b *Buffer) Melt() {
	if err := b.melt(); err != nil {
		Panic(err)
	}
}

func (b *Buffer) melt() error {
	b.Lock()
	defer b.Unlock()

	if !b.alive {
		return nil
	}

	if !b.mutable {
		if err := memProtect(b.inner, memcall.ReadWrite()); err != nil {
			return err
		}
		b.mutable = true
	}
	return nil
}

// Scramble attempts to overwrite the data with cryptographically-secure random bytes.
func (b *Buffer) Scramble() {
	if err := b.scramble(); err != nil {
		Panic(err)
	}
}

func (b *Buffer) scramble() error {
	b.Lock()
	defer b.Unlock()
	if !b.mutable {
		return ErrBufferImmutable
	}
	return Scramble(b.Data())
}

/*
Modify calls write with the Buffer's data from offset onward, holding the write lock while it runs. write must stay inside the slice it is given. An offset equal to the length of the data is allowed and gives write an empty slice.

Modify does nothing, and does not call write, if the Buffer has been destroyed.

If the Buffer is immutable, or offset lies outside the data, the session is purged and Modify panics with ErrBufferImmutable or ErrInvalidOffset. Writing to an immutable Buffer's memory directly ends the process with a fault that cannot be recovered and wipes nothing first; going through Modify turns the same mistake into an ordinary panic after everything has been wiped.
*/
func (b *Buffer) Modify(offset int, write func(dst []byte)) {
	// The panic comes after modify has released the lock. Panic purges the session, and the purge takes this Buffer's lock.
	if err := b.modify(offset, write); err != nil {
		Panic(err)
	}
}

func (b *Buffer) modify(offset int, write func(dst []byte)) error {
	b.Lock()
	defer b.Unlock()

	if !b.alive {
		return nil
	}
	if !b.mutable {
		return ErrBufferImmutable
	}
	if offset < 0 || offset > len(b.data) {
		return ErrInvalidOffset
	}

	write(b.data[offset:])
	return nil
}

/*
Destroy performs some security checks, securely wipes the contents of, and then releases a Buffer's memory back to the OS. If a security check fails, the process will attempt to wipe all it can before safely panicking.

If the Buffer has already been destroyed, the function does nothing and returns nil.
*/
func (b *Buffer) Destroy() {
	if err := b.destroy(); err != nil {
		Panic(err)
	}
	// Remove this one from global slice.
	buffers.remove(b)
}

// discard destroys the Buffer and takes it off the list of live buffers, reporting a failure as an error. Unlike Destroy it never panics, so it is safe to call with a lock held.
func (b *Buffer) discard() error {
	if err := b.destroy(); err != nil {
		return err
	}
	buffers.remove(b)
	return nil
}

// wipeInPlace zeroes the data of a Buffer without destroying it, making the
// memory writable first if the Buffer is frozen. Purge falls back to it for a
// Buffer whose destroy failed, so that the data is gone even though the memory
// could not be released. It never panics, so it is safe to call with the key
// mutex held.
func (b *Buffer) wipeInPlace() error {
	b.Lock()
	defer b.Unlock()

	if b.data == nil {
		return nil
	}
	if !b.mutable {
		if err := memProtect(b.inner, memcall.ReadWrite()); err != nil {
			return fmt.Errorf("<memguard::core> could not make an immutable buffer writable to wipe it: %w", err)
		}
		b.mutable = true
	}
	Wipe(b.data)
	return nil
}

func (b *Buffer) destroy() error {
	if b == nil {
		return nil
	}

	// Attain a mutex lock on this Buffer.
	b.Lock()
	defer b.Unlock()

	// Return if it's already destroyed.
	if !b.alive {
		return nil
	}

	// Make all of the memory readable and writable.
	if err := memProtect(b.memory, memcall.ReadWrite()); err != nil {
		return err
	}
	b.mutable = true

	// Wipe data field.
	Wipe(b.data)

	// Verify the canary
	if !Equal(b.preguard, b.postguard) || !Equal(b.preguard[:len(b.canary)], b.canary) {
		return errors.New("<memguard::core::buffer> canary verification failed; buffer overflow detected")
	}

	// Wipe the memory.
	Wipe(b.memory)

	// Free all related memory. Free wipes the region once more, unlocks it and
	// unmaps it, in that order, so the pages stay locked until the moment they
	// are released. There is deliberately no separate Unlock before it: memcall
	// refuses to unlock pages that are not locked, so a second attempt at
	// destroy, after Free had failed the first time, would stop at the Unlock
	// and never reach Free again.
	if err := memFree(b.memory); err != nil {
		return err
	}

	// Reset the fields.
	b.alive = false
	b.mutable = false
	b.data = nil
	b.memory = nil
	b.preguard = nil
	b.inner = nil
	b.postguard = nil
	b.canary = nil
	return nil
}

// Alive returns true if the buffer has not been destroyed.
func (b *Buffer) Alive() bool {
	b.RLock()
	defer b.RUnlock()
	return b.alive
}

// Mutable returns true if the buffer is mutable.
func (b *Buffer) Mutable() bool {
	b.RLock()
	defer b.RUnlock()
	return b.mutable
}

// isDestroyed returns true if the buffer is destroyed
func (b *Buffer) isDestroyed() bool {
	b.RLock()
	defer b.RUnlock()
	return b.data == nil
}

// BufferList stores a list of buffers in a thread-safe manner.
type bufferList struct {
	list []*Buffer
	sync.RWMutex
}

// Add appends a given Buffer to the list.
func (l *bufferList) add(b ...*Buffer) {
	l.Lock()
	defer l.Unlock()

	l.list = append(l.list, b...)
}

// Copy returns an instantaneous snapshot of the list.
func (l *bufferList) copy() []*Buffer {
	l.Lock()
	defer l.Unlock()

	list := make([]*Buffer, len(l.list))
	copy(list, l.list)

	return list
}

// Remove removes a given Buffer from the list.
func (l *bufferList) remove(b *Buffer) {
	l.Lock()
	defer l.Unlock()

	for i, v := range l.list {
		if v == b {
			l.list = append(l.list[:i], l.list[i+1:]...)
			break
		}
	}
}

// Exists checks if a given buffer is in the list.
func (l *bufferList) exists(b *Buffer) bool {
	l.RLock()
	defer l.RUnlock()

	for _, v := range l.list {
		if b == v {
			return true
		}
	}

	return false
}

// Flush clears the list and returns its previous contents.
func (l *bufferList) flush() []*Buffer {
	l.Lock()
	defer l.Unlock()

	list := make([]*Buffer, len(l.list))
	copy(list, l.list)

	l.list = nil

	return list
}
