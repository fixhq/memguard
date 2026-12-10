package memguard

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/fixhq/memguard/core"
)

func write(t *testing.T, s *Stream, b []byte) {
	orig := make([]byte, len(b))
	copy(orig, b)
	n, err := s.Write(b)
	if err != nil {
		t.Error("write should always succeed", err)
	}
	if n != len(b) {
		t.Error("not all data was written")
	}
	if !bytes.Equal(b, orig) {
		t.Error("buffer was modified by Write")
	}
}

func read(t *testing.T, s *Stream, ref []byte, expectedErr error) {
	b := make([]byte, len(ref))
	n, err := s.Read(b)
	if err != expectedErr {
		t.Error("Expected", expectedErr, "got;", err)
	}
	if n != len(b) {
		t.Error("not enough data read")
	}
	if !bytes.Equal(ref, b) {
		t.Error("data mismatch")
	}
}

func TestStreamNextFlush(t *testing.T) {
	s := NewStream()

	size := 2*StreamChunkSize + 1024
	b := make([]byte, size)
	ScrambleBytes(b)
	ref := make([]byte, len(b))
	copy(ref, b)
	write(t, s, b)

	c, err := s.Next()
	if err != nil {
		t.Fatal(err)
	}
	if c.Size() != StreamChunkSize {
		t.Error(c.Size())
	}
	if !c.EqualTo(ref[:StreamChunkSize]) {
		t.Error("incorrect data")
	}
	c.Destroy()

	c, err = s.Flush()
	if err != nil {
		t.Fatal(err)
	}
	if c.Size() != size-StreamChunkSize {
		t.Error("unexpected length:", c.Size())
	}
	if !c.EqualTo(ref[StreamChunkSize:]) {
		t.Error("incorrect data")
	}
	c.Destroy()
}

func TestStreamReadWrite(t *testing.T) {
	// Create new stream object.
	s := NewStream()

	// Initialize some data to store.
	b := make([]byte, 1024)
	ScrambleBytes(b)
	ref := make([]byte, len(b))
	copy(ref, b)

	// Write the data to the stream.
	write(t, s, b)

	// Read the data back.
	read(t, s, ref, nil)

	// Check for end of data error
	read(t, s, nil, io.EOF)

	// Write more than the pagesize to the stream
	b = make([]byte, os.Getpagesize()*4+16)
	ScrambleBytes(b)
	copy(b[os.Getpagesize()*4:], []byte("yellow submarine"))
	ref = make([]byte, len(b))
	copy(ref, b)
	write(t, s, b)

	// Read back four pages
	for i := 0; i < 4; i++ {
		read(t, s, ref[i*os.Getpagesize():(i+1)*os.Getpagesize()], nil)
	}

	// Read back the remaining data
	read(t, s, []byte("yellow submarine"), nil)

	// Should be no data left
	read(t, s, nil, io.EOF)

	// Test reading less data than is in the chunk
	data := make([]byte, 16)
	ScrambleBytes(data)
	ref = make([]byte, len(data))
	copy(ref, data)
	write(t, s, data)
	write(t, s, data) // have two enclaves in the stream, 32 bytes total
	read(t, s, ref[:4], nil)
	read(t, s, ref[4:8], nil)
	read(t, s, ref[8:], nil)
	read(t, s, ref, nil)
	read(t, s, nil, io.EOF)

	// Test reading after purging the session
	ScrambleBytes(data)
	write(t, s, data)
	Purge() // wipes the enclaves a stream holds
	read(t, s, nil, core.ErrEnclaveExpired)
}

func TestStreamingSanity(t *testing.T) {
	s := NewStream()

	// write 2 pages + 1024 bytes to the stream
	size := 2*os.Getpagesize() + 1024
	b := make([]byte, size)
	ScrambleBytes(b)
	ref := make([]byte, len(b))
	copy(ref, b)
	write(t, s, b)

	// read it back exactly
	c, err := NewBufferFromReader(s, size)
	if err != nil {
		t.Fatal(err)
	}
	if c.Size() != size {
		t.Error("not enough data read back")
	}
	if !c.EqualTo(ref) {
		t.Error("data mismatch")
	}
	c.Destroy()

	// should be no data left
	read(t, s, nil, io.EOF)

	// write the data back to the stream
	copy(b, ref)
	write(t, s, b)

	// read it all back
	c, err = NewBufferFromEntireReader(s)
	if err != nil {
		t.Fatal(err)
	}
	if c.Size() != size {
		t.Error("not enough data read back")
	}
	if !c.EqualTo(ref) {
		t.Error("data mismatch")
	}
	c.Destroy()

	// should be no data left
	read(t, s, nil, io.EOF)

	// write a page + 1024 bytes
	size = os.Getpagesize() + 1024
	b = make([]byte, size)
	b[size-1] = 'x'
	write(t, s, b)

	// read it back until the delimiter
	c, err = NewBufferFromReaderUntil(s, 'x')
	if err != nil {
		t.Fatal(err)
	}
	if c.Size() != size-1 {
		t.Error("not enough data read back:", c.Size(), "want", size-1)
	}
	if !c.EqualTo(make([]byte, size-1)) {
		t.Error("data mismatch")
	}
	c.Destroy()

	// should be no data left
	read(t, s, nil, io.EOF)
}

func TestStreamSize(t *testing.T) {
	s := NewStream()

	if s.Size() != 0 {
		t.Error("size is", s.Size())
	}

	size := 1024 * 32
	b := make([]byte, size)
	write(t, s, b)

	if s.Size() != size {
		t.Error("size should be", size, "instead is", s.Size())
	}
}

func BenchmarkStreamWrite(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(int64(StreamChunkSize))

	s := NewStream()
	buf := make([]byte, StreamChunkSize)
	for i := 0; i < b.N; i++ {
		if _, err := s.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
	runtime.KeepAlive(s)
}

func BenchmarkStreamRead(b *testing.B) {
	s := NewStream()
	buf := make([]byte, StreamChunkSize)
	for i := 0; i < b.N; i++ {
		if _, err := s.Write(buf); err != nil {
			b.Fatal(err)
		}
	}

	b.ReportAllocs()
	b.SetBytes(int64(StreamChunkSize))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		if _, err := s.Read(buf); err != nil {
			b.Fatal(err)
		}
	}

	runtime.KeepAlive(s)
}

// TestStreamChunkSize checks how Write treats StreamChunkSize. A size below
// one is refused with ErrStreamChunkSize and writes nothing: zero used to make
// Write loop forever and a negative size used to panic. Small and very large
// sizes must still round-trip the data in the right number of chunks.
func TestStreamChunkSize(t *testing.T) {
	original := StreamChunkSize
	defer func() { StreamChunkSize = original }()

	data := []byte("yellow submarine")

	for _, size := range []int{0, -1, math.MinInt} {
		StreamChunkSize = size
		s := NewStream()

		done := make(chan struct{})
		var n int
		var err error
		go func() {
			defer close(done)
			n, err = s.Write(data)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("Write with StreamChunkSize = %d did not return within 5 seconds", size)
		}

		if !errors.Is(err, ErrStreamChunkSize) {
			t.Errorf("Write with StreamChunkSize = %d returned error %v, want ErrStreamChunkSize", size, err)
		}
		if n != 0 {
			t.Errorf("Write with StreamChunkSize = %d reported %d bytes written, want 0", size, n)
		}
		if s.Size() != 0 || s.Len() != 0 {
			t.Errorf("Write with StreamChunkSize = %d left %d bytes in %d chunks, want an empty stream", size, s.Size(), s.Len())
		}
	}

	for _, tc := range []struct {
		name       string
		size       int
		wantChunks int
	}{
		{name: "one byte per chunk", size: 1, wantChunks: 16},
		{name: "chunks of five, last one short", size: 5, wantChunks: 4},
		{name: "exactly the data length", size: 16, wantChunks: 1},
		{name: "one more than the data length", size: 17, wantChunks: 1},
		{name: "the largest int", size: math.MaxInt, wantChunks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			StreamChunkSize = tc.size
			s := NewStream()

			n, err := s.Write(data)
			if err != nil || n != len(data) {
				t.Fatalf("Write() = %d, %v, want %d, nil", n, err, len(data))
			}
			if s.Len() != tc.wantChunks {
				t.Errorf("the stream holds %d chunks, want %d", s.Len(), tc.wantChunks)
			}
			if s.Size() != len(data) {
				t.Errorf("the stream holds %d bytes, want %d", s.Size(), len(data))
			}

			all, err := s.Flush()
			if err != nil {
				t.Fatalf("Flush() error = %v", err)
			}
			defer all.Destroy()
			if !all.EqualTo(data) {
				t.Error("the data read back differs from the data written")
			}
		})
	}
}
