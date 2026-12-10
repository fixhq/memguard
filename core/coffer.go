package core

import (
	"errors"
	"sync"
	"time"
)

// Interval of time between each verify & re-key cycle.
const interval = 500 * time.Millisecond

// ErrCofferExpired is returned when a function attempts to perform an operation using a secure key container that has been wiped and destroyed.
var ErrCofferExpired = errors.New("<memguard::core::ErrCofferExpired> attempted usage of destroyed key object")

/*
Coffer is a specialized container for securing highly-sensitive, 32 byte values.
*/
type Coffer struct {
	left  *Buffer
	right *Buffer
	rand  *Buffer
	done  chan struct{}
	sync.Mutex
}

// NewCoffer is a raw constructor for the *Coffer object. If the Coffer cannot be built, for example because the kernel refuses to lock its memory, the session is purged and NewCoffer panics. It must not be called with the key mutex held; see NewBuffer.
func NewCoffer() *Coffer {
	s, err := newCoffer()
	if err != nil {
		Panic(err)
	}
	return s
}

// newCoffer constructs a Coffer and reports every failure as an error. It never panics and never purges, so it is safe to call with the key mutex held. On failure nothing is left allocated.
func newCoffer() (*Coffer, error) {
	s := new(Coffer)

	// Give back whatever was allocated before a failure. The buffers hold nothing secret yet, so a failure to destroy one is dropped in favor of the error that caused it.
	release := func(cause error) (*Coffer, error) {
		for _, b := range []*Buffer{s.left, s.right, s.rand} {
			if b.destroy() == nil {
				buffers.remove(b)
			}
		}
		return nil, cause
	}

	var err error
	if s.left, err = newBuffer(32); err != nil {
		return release(err)
	}
	if s.right, err = newBuffer(32); err != nil {
		return release(err)
	}
	if s.rand, err = newBuffer(32); err != nil {
		return release(err)
	}

	s.done = make(chan struct{})
	if err := s.Init(); err != nil {
		return release(err)
	}

	go s.rekeyLoop()

	return s, nil
}

// rekeyLoop re-keys the Coffer at a fixed interval until the Coffer is
// destroyed. It runs on its own goroutine for the life of the Coffer.
//
// It is a named method, and not a function literal, so that the goroutine has
// a name that does not change when the code around it does:
// "github.com/fixhq/memguard/core.(*Coffer).rekeyLoop". Programs that check for
// leaked goroutines have to tell their checker to expect this one, and they do
// it by that name. TestRekeyGoroutineName fails if it changes.
func (s *Coffer) rekeyLoop() {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if err := s.Rekey(); err != nil {
				return
			}
		}
	}
}

// Init is used to reset the value stored inside a Coffer to a new random 32 byte value, overwriting the old.
func (s *Coffer) Init() error {
	s.Lock()
	defer s.Unlock()
	if s.destroyed() {
		return ErrCofferExpired
	}

	if err := Scramble(s.left.Data()); err != nil {
		return err
	}
	if err := Scramble(s.right.Data()); err != nil {
		return err
	}

	// left = left XOR hash(right)
	hr := Hash(s.right.Data())
	for i := range hr {
		s.left.Data()[i] ^= hr[i]
	}
	Wipe(hr)

	return nil
}

/*
View returns a snapshot of the contents of a Coffer inside a Buffer. As usual the Buffer should be destroyed as soon as possible after use by calling the Destroy method.

An error is returned if the Coffer has been destroyed or if the Buffer cannot be created, for example because the kernel refuses to lock its memory. View does not panic: it holds the Coffer's lock, and a panic purges the session, which needs that lock.
*/
func (s *Coffer) View() (*Buffer, error) {
	s.Lock()
	defer s.Unlock()
	if s.destroyed() {
		return nil, ErrCofferExpired
	}
	b, err := newBuffer(32)
	if err != nil {
		return nil, err
	}

	// data = hash(right) XOR left
	h := Hash(s.right.Data())

	for i := range b.Data() {
		b.Data()[i] = h[i] ^ s.left.Data()[i]
	}
	Wipe(h)

	return b, nil
}

/*
Rekey is used to re-key a Coffer. Ideally this should be done at short, regular intervals.
*/
func (s *Coffer) Rekey() error {
	s.Lock()
	defer s.Unlock()
	if s.destroyed() {
		return ErrCofferExpired
	}

	if err := Scramble(s.rand.Data()); err != nil {
		return err
	}

	// Hash the current right partition for later.
	hashRightCurrent := Hash(s.right.Data())

	// new_right = current_right XOR buf32
	for i := range s.right.Data() {
		s.right.Data()[i] ^= s.rand.Data()[i]
	}

	// new_left = current_left XOR hash(current_right) XOR hash(new_right)
	hashRightNew := Hash(s.right.Data())
	for i := range s.left.Data() {
		s.left.Data()[i] ^= hashRightCurrent[i] ^ hashRightNew[i]
	}
	Wipe(hashRightNew)
	Wipe(hashRightCurrent)

	return nil
}

/*
Destroy wipes and cleans up all memory related to a Coffer object. Once this method has been called, the Coffer can no longer be used and a new one should be created instead.
*/
func (s *Coffer) Destroy() error {
	s.Lock()
	defer s.Unlock()

	// Signal the re-key goroutine to stop.
	if s.done != nil {
		select {
		case <-s.done:
			// Already closed.
		default:
			close(s.done)
		}
	}

	err1 := s.left.destroy()
	if err1 == nil {
		buffers.remove(s.left)
	}
	err2 := s.right.destroy()
	if err2 == nil {
		buffers.remove(s.right)
	}
	err3 := s.rand.destroy()
	if err3 == nil {
		buffers.remove(s.rand)
	}

	errS := ""
	if err1 != nil {
		errS = errS + err1.Error() + "\n"
	}
	if err2 != nil {
		errS = errS + err2.Error() + "\n"
	}
	if err3 != nil {
		errS = errS + err3.Error() + "\n"
	}
	if errS == "" {
		return nil
	}
	return errors.New(errS)
}

// Destroyed returns a boolean value indicating if a Coffer has been destroyed.
func (s *Coffer) Destroyed() bool {
	if s == nil {
		return true
	}

	s.Lock()
	defer s.Unlock()

	return s.destroyed()
}

func (s *Coffer) destroyed() bool {
	if s.left == nil || s.right == nil {
		return true
	}

	return s.left.isDestroyed() || s.right.isDestroyed()
}
