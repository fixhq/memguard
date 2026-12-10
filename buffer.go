package memguard

import (
	"bytes"
	"errors"
	"io"
	"os"
	"unsafe"

	"github.com/fixhq/memguard/core"
)

/*
LockedBuffer is a structure that holds raw sensitive data.

The number of LockedBuffers that you are able to create is limited by how much memory your system's kernel allows each process to mlock/VirtualLock. Therefore you should call Destroy on LockedBuffers that you no longer need or defer a Destroy call after creating a new LockedBuffer.

There is no finalizer. A LockedBuffer that is dropped without Destroy is never cleaned up by the garbage collector: its memory stays locked and mapped, with its contents, for the life of the process.
*/
type LockedBuffer struct {
	*core.Buffer
}

// Constructs a LockedBuffer object from a core.Buffer. No finalizer is set; see LockedBuffer.
func newBuffer(buf *core.Buffer) *LockedBuffer {
	return &LockedBuffer{Buffer: buf}
}

// Constructs a quasi-destroyed LockedBuffer with size zero.
func newNullBuffer() *LockedBuffer {
	return &LockedBuffer{Buffer: new(core.Buffer)}
}

/*
NewBuffer creates a mutable data container of the specified size.
*/
func NewBuffer(size int) *LockedBuffer {
	// Construct a Buffer of the specified size.
	buf, err := core.NewBuffer(size)
	if err != nil {
		return newNullBuffer()
	}

	// Construct and return the wrapped container object.
	return newBuffer(buf)
}

/*
NewBufferFromBytes constructs an immutable buffer from a byte slice. The source buffer is wiped after the value has been copied over to the created container.
*/
func NewBufferFromBytes(src []byte) *LockedBuffer {
	// Construct a buffer of the correct size.
	b := NewBuffer(len(src))
	if b.Size() == 0 {
		return b
	}

	// Move the data over.
	b.Move(src)

	// Make the buffer immutable.
	b.Freeze()

	// Return the created Buffer object.
	return b
}

/*
NewBufferFromReader reads some number of bytes from an io.Reader into an immutable LockedBuffer.

An error is returned precisely when the number of bytes read is less than the requested amount. Any data read is returned in either case.
*/
func NewBufferFromReader(r io.Reader, size int) (*LockedBuffer, error) {
	// Construct a buffer of the provided size.
	b := NewBuffer(size)
	if b.Size() == 0 {
		return b, nil
	}

	// Attempt to fill it with data from the Reader.
	if n, err := io.ReadFull(r, b.Bytes()); err != nil {
		if n == 0 {
			// nothing was read
			b.Destroy()
			return newNullBuffer(), err
		}

		// partial read
		d := NewBuffer(n)
		d.Copy(b.Bytes()[:n])
		d.Freeze()
		b.Destroy()
		return d, err
	}

	// success
	b.Freeze()
	return b, nil
}

/*
NewBufferFromReaderUntil constructs an immutable buffer containing data sourced from an io.Reader object.

If an error is encountered before the delimiter value, the error will be returned along with the data read up until that point.
*/
func NewBufferFromReaderUntil(r io.Reader, delim byte) (*LockedBuffer, error) {
	if r == nil {
		return newNullBuffer(), errors.New("<memguard::NewBufferFromReaderUntil> reader is nil")
	}

	// Construct a buffer with a data page that fills an entire memory page.
	b := NewBuffer(os.Getpagesize())

	// Loop over the buffer a byte at a time.
	for i := 0; ; i++ {
		// If we have filled this buffer...
		if i == b.Size() {
			// Construct a new buffer that is a page size larger.
			c := NewBuffer(b.Size() + os.Getpagesize())

			// Copy the data over.
			c.Copy(b.Bytes())

			// Destroy the old one and reassign its variable.
			b.Destroy()
			b = c
		}

		// Attempt to read a single byte.
		n, err := r.Read(b.Bytes()[i : i+1])
		if n != 1 { // if we did not read a byte
			if err == nil { // and there was no error
				i-- // try again
				continue
			}
			// if instead there was an error, we're done early
			if i == 0 { // no data read
				b.Destroy()
				return newNullBuffer(), err
			}
			d := NewBuffer(i)
			d.Copy(b.Bytes()[:i])
			d.Freeze()
			b.Destroy()
			return d, err
		}
		// we managed to read a byte, check if it was the delimiter
		// note that errors are ignored in this case where we got data
		if b.Bytes()[i] == delim {
			if i == 0 {
				// if first byte was delimiter, there's no data to return
				b.Destroy()
				return newNullBuffer(), nil
			}
			d := NewBuffer(i)
			d.Copy(b.Bytes()[:i])
			d.Freeze()
			b.Destroy()
			return d, nil
		}
	}
}

/*
NewBufferFromEntireReader reads from an io.Reader into an immutable buffer. It will continue reading until EOF.

A nil error is returned precisely when we managed to read all the way until EOF. Any data read is returned in either case.
*/
func NewBufferFromEntireReader(r io.Reader) (*LockedBuffer, error) {
	if r == nil {
		return newNullBuffer(), errors.New("<memguard::NewBufferFromEntireReader> reader is nil")
	}

	// Create a buffer with a data region of one page size.
	b := NewBuffer(os.Getpagesize())

	for read := 0; ; {
		// Attempt to read some data from the reader.
		n, err := r.Read(b.Bytes()[read:])

		// Nothing read but no error, try again.
		if n == 0 && err == nil {
			continue
		}

		// 1) so either have data and no error
		// 2) or have error and no data
		// 3) or both have data and have error

		// Increment the read count by the number of bytes that we just read.
		read += n

		if err != nil {
			// Suppress EOF error
			if err == io.EOF {
				err = nil
			}
			// We're done, return the data.
			if read == 0 {
				// No data read.
				b.Destroy()
				return newNullBuffer(), err
			}
			d := NewBuffer(read)
			d.Copy(b.Bytes()[:read])
			d.Freeze()
			b.Destroy()
			return d, err
		}

		// If we've filled this buffer, grow it by another page size.
		if len(b.Bytes()[read:]) == 0 {
			d := NewBuffer(b.Size() + os.Getpagesize())
			d.Copy(b.Bytes())
			b.Destroy()
			b = d
		}
	}
}

/*
NewBufferRandom constructs an immutable buffer filled with cryptographically-secure random bytes.
*/
func NewBufferRandom(size int) *LockedBuffer {
	// Construct a buffer of the specified size.
	b := NewBuffer(size)
	if b.Size() == 0 {
		return b
	}

	// Fill the buffer with random bytes.
	b.Scramble()

	// Make the buffer immutable.
	b.Freeze()

	// Return the created Buffer object.
	return b
}

// Freeze makes a LockedBuffer's memory immutable. The call can be reversed with Melt.
func (b *LockedBuffer) Freeze() {
	b.Buffer.Freeze()
}

// Melt makes a LockedBuffer's memory mutable. The call can be reversed with Freeze.
func (b *LockedBuffer) Melt() {
	b.Buffer.Melt()
}

/*
Seal takes a LockedBuffer object and returns its contents encrypted inside a sealed Enclave object. The LockedBuffer is subsequently destroyed and its contents wiped.

If Seal is called on a destroyed buffer, a nil enclave is returned.
*/
func (b *LockedBuffer) Seal() *Enclave {
	e, err := core.Seal(b.Buffer)
	if err != nil {
		if err == core.ErrBufferExpired {
			return nil
		}
		core.Panic(err)
	}
	return &Enclave{Enclave: e}
}

/*
Copy performs a time-constant copy into a LockedBuffer. Move is preferred if the source is not also a LockedBuffer or if the source is no longer needed.

The LockedBuffer must be mutable; see CopyAt.
*/
func (b *LockedBuffer) Copy(src []byte) {
	b.CopyAt(0, src)
}

/*
CopyAt performs a time-constant copy into a LockedBuffer at an offset. Move is preferred if the source is not also a LockedBuffer or if the source is no longer needed.

The LockedBuffer must be mutable and the offset must lie within its data. Otherwise the session is purged and CopyAt panics, with core.ErrBufferImmutable or core.ErrInvalidOffset. Nothing happens if the LockedBuffer has been destroyed.
*/
func (b *LockedBuffer) CopyAt(offset int, src []byte) {
	b.Modify(offset, func(dst []byte) {
		core.Copy(dst, src)
	})
}

/*
Move performs a time-constant move into a LockedBuffer. The source is wiped after the bytes are copied.

The LockedBuffer must be mutable; see MoveAt.
*/
func (b *LockedBuffer) Move(src []byte) {
	b.MoveAt(0, src)
}

/*
MoveAt performs a time-constant move into a LockedBuffer at an offset. The source is wiped after the bytes are copied.

The LockedBuffer must be mutable and the offset must lie within its data. Otherwise the session is purged and MoveAt panics, with core.ErrBufferImmutable or core.ErrInvalidOffset. Nothing happens, and the source is not wiped, if the LockedBuffer has been destroyed.
*/
func (b *LockedBuffer) MoveAt(offset int, src []byte) {
	b.Modify(offset, func(dst []byte) {
		core.Move(dst, src)
	})
}

/*
Scramble attempts to overwrite the data with cryptographically-secure random bytes.
*/
func (b *LockedBuffer) Scramble() {
	if !b.IsAlive() {
		return
	}

	b.Buffer.Scramble()
}

/*
Wipe overwrites the data with zeros.

The LockedBuffer must be mutable. Otherwise the session is purged and Wipe panics with core.ErrBufferImmutable. Nothing happens if the LockedBuffer has been destroyed. Destroy wipes a LockedBuffer whatever its state and is the way to dispose of one.
*/
func (b *LockedBuffer) Wipe() {
	b.Modify(0, core.Wipe)
}

/*
Size gives you the length of a given LockedBuffer's data segment. A destroyed LockedBuffer will have a size of zero.
*/
func (b *LockedBuffer) Size() int {
	return len(b.Bytes())
}

/*
Destroy wipes and frees the underlying memory of a LockedBuffer. The LockedBuffer will not be accessible or usable after this calls is made.
*/
func (b *LockedBuffer) Destroy() {
	b.Buffer.Destroy()
}

/*
IsAlive returns a boolean value indicating if a LockedBuffer is alive, i.e. that it has not been destroyed.
*/
func (b *LockedBuffer) IsAlive() bool {
	return b.Alive()
}

/*
IsMutable returns a boolean value indicating if a LockedBuffer is mutable.
*/
func (b *LockedBuffer) IsMutable() bool {
	return b.Mutable()
}

/*
EqualTo performs a time-constant comparison on the contents of a LockedBuffer with a given buffer.

A LockedBuffer that holds no data always returns false, whatever it is compared with. That covers a destroyed LockedBuffer, one destroyed by Purge, and the empty one that the constructors return for a size below one. In particular it is not equal to a nil or empty argument.
*/
func (b *LockedBuffer) EqualTo(buf []byte) bool {
	b.RLock()
	defer b.RUnlock()

	// A LockedBuffer with no data has nothing to match. Without this check its zero bytes would equal any empty argument, so a comparison against a destroyed key would succeed for empty input.
	data := b.Bytes()
	if len(data) == 0 {
		return false
	}

	return core.Equal(data, buf)
}

/*
	Functions for representing the memory region as various data types.
*/

/*
Bytes returns a byte slice referencing the protected region of memory.
*/
func (b *LockedBuffer) Bytes() []byte {
	return b.Data()
}

/*
Reader returns a Reader object referencing the protected region of memory.
*/
func (b *LockedBuffer) Reader() *bytes.Reader {
	return bytes.NewReader(b.Bytes())
}

/*
String returns a string representation of the protected region of memory.

WARNING: The string is a copy of the data on the ordinary Go heap. It is not locked, it cannot be wiped, and it stays in memory until the garbage collector reuses the space, which may be long after the LockedBuffer is destroyed. Use Bytes where the data can stay in protected memory.
*/
func (b *LockedBuffer) String() string {
	return string(b.Bytes())
}

/*
Uint16 returns a slice pointing to the protected region of memory with the data represented as a sequence of unsigned 16 bit integers. Its length will be half that of the byte slice, excluding any remaining part that doesn't form a complete uint16 value.

If called on a destroyed LockedBuffer, a nil slice will be returned.

WARNING: The returned slice points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the slice beyond the lifetime of the LockedBuffer.

The data sits at the end of its memory pages, so it starts on a two-byte boundary only when the size of the LockedBuffer is a multiple of two. For any other size the elements of the returned slice are not aligned. That works on amd64 and arm64 and may fault on processors that require aligned access.
*/
func (b *LockedBuffer) Uint16() []uint16 {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Compute size of new slice representation.
	size := b.Size() / 2
	if size < 1 {
		return nil
	}

	// View the same memory as a slice of the wider type.
	return unsafe.Slice((*uint16)(unsafe.Pointer(&b.Bytes()[0])), size) // #nosec G103 -- safe: alive-checked, mlock'd memory; the length is derived from the buffer's size above
}

/*
Uint32 returns a slice pointing to the protected region of memory with the data represented as a sequence of unsigned 32 bit integers. Its length will be one quarter that of the byte slice, excluding any remaining part that doesn't form a complete uint32 value.

If called on a destroyed LockedBuffer, a nil slice will be returned.

WARNING: The returned slice points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the slice beyond the lifetime of the LockedBuffer.

The data sits at the end of its memory pages, so it starts on a four-byte boundary only when the size of the LockedBuffer is a multiple of four. For any other size the elements of the returned slice are not aligned. That works on amd64 and arm64 and may fault on processors that require aligned access.
*/
func (b *LockedBuffer) Uint32() []uint32 {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Compute size of new slice representation.
	size := b.Size() / 4
	if size < 1 {
		return nil
	}

	// View the same memory as a slice of the wider type.
	return unsafe.Slice((*uint32)(unsafe.Pointer(&b.Bytes()[0])), size) // #nosec G103 -- safe: alive-checked, mlock'd memory; the length is derived from the buffer's size above
}

/*
Uint64 returns a slice pointing to the protected region of memory with the data represented as a sequence of unsigned 64 bit integers. Its length will be one eighth that of the byte slice, excluding any remaining part that doesn't form a complete uint64 value.

If called on a destroyed LockedBuffer, a nil slice will be returned.

WARNING: The returned slice points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the slice beyond the lifetime of the LockedBuffer.

The data sits at the end of its memory pages, so it starts on a eight-byte boundary only when the size of the LockedBuffer is a multiple of eight. For any other size the elements of the returned slice are not aligned. That works on amd64 and arm64 and may fault on processors that require aligned access.
*/
func (b *LockedBuffer) Uint64() []uint64 {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Compute size of new slice representation.
	size := b.Size() / 8
	if size < 1 {
		return nil
	}

	// View the same memory as a slice of the wider type.
	return unsafe.Slice((*uint64)(unsafe.Pointer(&b.Bytes()[0])), size) // #nosec G103 -- safe: alive-checked, mlock'd memory; the length is derived from the buffer's size above
}

/*
Int8 returns a slice pointing to the protected region of memory with the data represented as a sequence of signed 8 bit integers. If called on a destroyed LockedBuffer, a nil slice will be returned.

WARNING: The returned slice points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the slice beyond the lifetime of the LockedBuffer.
*/
func (b *LockedBuffer) Int8() []int8 {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// View the same memory as a slice of the wider type.
	return unsafe.Slice((*int8)(unsafe.Pointer(&b.Bytes()[0])), b.Size()) // #nosec G103 -- safe: alive-checked, mlock'd memory; the length is derived from the buffer's size above
}

/*
Int16 returns a slice pointing to the protected region of memory with the data represented as a sequence of signed 16 bit integers. Its length will be half that of the byte slice, excluding any remaining part that doesn't form a complete int16 value.

If called on a destroyed LockedBuffer, a nil slice will be returned.

WARNING: The returned slice points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the slice beyond the lifetime of the LockedBuffer.

The data sits at the end of its memory pages, so it starts on a two-byte boundary only when the size of the LockedBuffer is a multiple of two. For any other size the elements of the returned slice are not aligned. That works on amd64 and arm64 and may fault on processors that require aligned access.
*/
func (b *LockedBuffer) Int16() []int16 {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Compute size of new slice representation.
	size := b.Size() / 2
	if size < 1 {
		return nil
	}

	// View the same memory as a slice of the wider type.
	return unsafe.Slice((*int16)(unsafe.Pointer(&b.Bytes()[0])), size) // #nosec G103 -- safe: alive-checked, mlock'd memory; the length is derived from the buffer's size above
}

/*
Int32 returns a slice pointing to the protected region of memory with the data represented as a sequence of signed 32 bit integers. Its length will be one quarter that of the byte slice, excluding any remaining part that doesn't form a complete int32 value.

If called on a destroyed LockedBuffer, a nil slice will be returned.

WARNING: The returned slice points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the slice beyond the lifetime of the LockedBuffer.

The data sits at the end of its memory pages, so it starts on a four-byte boundary only when the size of the LockedBuffer is a multiple of four. For any other size the elements of the returned slice are not aligned. That works on amd64 and arm64 and may fault on processors that require aligned access.
*/
func (b *LockedBuffer) Int32() []int32 {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Compute size of new slice representation.
	size := b.Size() / 4
	if size < 1 {
		return nil
	}

	// View the same memory as a slice of the wider type.
	return unsafe.Slice((*int32)(unsafe.Pointer(&b.Bytes()[0])), size) // #nosec G103 -- safe: alive-checked, mlock'd memory; the length is derived from the buffer's size above
}

/*
Int64 returns a slice pointing to the protected region of memory with the data represented as a sequence of signed 64 bit integers. Its length will be one eighth that of the byte slice, excluding any remaining part that doesn't form a complete int64 value.

If called on a destroyed LockedBuffer, a nil slice will be returned.

WARNING: The returned slice points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the slice beyond the lifetime of the LockedBuffer.

The data sits at the end of its memory pages, so it starts on a eight-byte boundary only when the size of the LockedBuffer is a multiple of eight. For any other size the elements of the returned slice are not aligned. That works on amd64 and arm64 and may fault on processors that require aligned access.
*/
func (b *LockedBuffer) Int64() []int64 {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Compute size of new slice representation.
	size := b.Size() / 8
	if size < 1 {
		return nil
	}

	// View the same memory as a slice of the wider type.
	return unsafe.Slice((*int64)(unsafe.Pointer(&b.Bytes()[0])), size) // #nosec G103 -- safe: alive-checked, mlock'd memory; the length is derived from the buffer's size above
}

/*
ByteArray8 returns a pointer to some 8 byte array. Care must be taken not to dereference the pointer and instead pass it around as-is.

The length of the buffer must be at least 8 bytes in size and the LockedBuffer should not be destroyed. In either of these cases a nil value is returned.

WARNING: The returned pointer points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the pointer beyond the lifetime of the LockedBuffer.
*/
func (b *LockedBuffer) ByteArray8() *[8]byte {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Check if the length is large enough.
	if len(b.Bytes()) < 8 {
		return nil
	}

	// Cast the representation to the correct type.
	return (*[8]byte)(unsafe.Pointer(&b.Bytes()[0])) // #nosec G103 -- safe: alive-checked, length >= 8 verified above
}

/*
ByteArray16 returns a pointer to some 16 byte array. Care must be taken not to dereference the pointer and instead pass it around as-is.

The length of the buffer must be at least 16 bytes in size and the LockedBuffer should not be destroyed. In either of these cases a nil value is returned.

WARNING: The returned pointer points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the pointer beyond the lifetime of the LockedBuffer.
*/
func (b *LockedBuffer) ByteArray16() *[16]byte {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Check if the length is large enough.
	if len(b.Bytes()) < 16 {
		return nil
	}

	// Cast the representation to the correct type.
	return (*[16]byte)(unsafe.Pointer(&b.Bytes()[0])) // #nosec G103 -- safe: alive-checked, length >= 16 verified above
}

/*
ByteArray32 returns a pointer to some 32 byte array. Care must be taken not to dereference the pointer and instead pass it around as-is.

The length of the buffer must be at least 32 bytes in size and the LockedBuffer should not be destroyed. In either of these cases a nil value is returned.

WARNING: The returned pointer points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the pointer beyond the lifetime of the LockedBuffer.
*/
func (b *LockedBuffer) ByteArray32() *[32]byte {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Check if the length is large enough.
	if len(b.Bytes()) < 32 {
		return nil
	}

	// Cast the representation to the correct type.
	return (*[32]byte)(unsafe.Pointer(&b.Bytes()[0])) // #nosec G103 -- safe: alive-checked, length >= 32 verified above
}

/*
ByteArray64 returns a pointer to some 64 byte array. Care must be taken not to dereference the pointer and instead pass it around as-is.

The length of the buffer must be at least 64 bytes in size and the LockedBuffer should not be destroyed. In either of these cases a nil value is returned.

WARNING: The returned pointer points directly into mlock'd memory. It becomes invalid after Destroy is called — any subsequent access results in undefined behavior. Do not retain the pointer beyond the lifetime of the LockedBuffer.
*/
func (b *LockedBuffer) ByteArray64() *[64]byte {

	// Check if still alive.
	if !b.Alive() {
		return nil
	}

	b.RLock()
	defer b.RUnlock()

	// Check if the length is large enough.
	if len(b.Bytes()) < 64 {
		return nil
	}

	// Cast the representation to the correct type.
	return (*[64]byte)(unsafe.Pointer(&b.Bytes()[0])) // #nosec G103 -- safe: alive-checked, length >= 64 verified above
}
