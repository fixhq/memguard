package memguard

import (
	"os"
	"os/signal"
	"sync"

	"github.com/fixhq/memguard/core"
)

// catcher is what one call to CatchSignal sets up: the channel on which the
// runtime delivers the signals named in that call, and a channel that is closed
// when a later call replaces it.
type catcher struct {
	signals chan os.Signal
	retired chan struct{}
}

var (
	// Guards current, and makes one call's replacement of another complete
	// before the next begins.
	catcherMu sync.Mutex

	// The catcher set up by the most recent call to CatchSignal, if any.
	current *catcher
)

/*
CatchSignal assigns a given function to be run in the event of one of the given signals being received by the process.

 1. Signal is caught by the process
 2. Interrupt handler is executed
 3. Secure session state is wiped
 4. Process terminates with exit code 1

Both arguments are required, and CatchSignal purges the session and panics if either is missing:

  - At least one signal must be named. An empty list would mean every signal, and that includes signals a healthy program receives all the time: the Go runtime sends SIGURG to its own threads to schedule goroutines, a terminal sends SIGWINCH when its window is resized, and the kernel sends SIGCHLD when a child process exits. Each of them would end the process.
  - The function must not be nil. Pass a function that does nothing if there is nothing to do before the wipe.

This function can be called multiple times with the effect that only the last call will have any effect: its function replaces the earlier one, and only the signals it names are caught. The replacement is complete when the call returns. A signal named only in an earlier call goes back to whatever the program otherwise does with it, which for most signals is to end the process without wiping anything. Channels the program has registered itself with signal.Notify are not affected.
*/
func CatchSignal(f func(os.Signal), signals ...os.Signal) {
	// Refuse arguments that cannot work now, at setup, and not when a signal arrives.
	if f == nil {
		core.Panic("<memguard::CatchSignal> the handler function is nil")
	}
	if len(signals) == 0 {
		core.Panic("<memguard::CatchSignal> no signals were given; name the signals to catch, for example os.Interrupt")
	}

	// Each call gets its own channel and its own goroutine. The goroutine ends
	// when a signal arrives, by ending the process, or when a later call
	// retires this one.
	next := &catcher{
		signals: make(chan os.Signal, 4),
		retired: make(chan struct{}),
	}
	go next.wait(f)

	catcherMu.Lock()
	defer catcherMu.Unlock()

	// Register the new signals before retiring the previous catcher, so a
	// signal named in both calls is caught throughout the changeover.
	//
	// Only memguard's own channels are touched. Registrations the program has
	// made on its own channels for the same signals are left as they are.
	signal.Notify(next.signals, signals...)
	if current != nil {
		// Stop guarantees that nothing more is delivered to the old channel
		// once it returns, so from here the earlier call's signals are no
		// longer caught.
		signal.Stop(current.signals)
		close(current.retired)
	}
	current = next
}

// wait blocks until one of the catcher's signals arrives or a later call to
// CatchSignal retires it. On a signal it runs f, wipes the session and ends the
// process.
//
// It is a named method, and not a function literal, so that the goroutine has
// a name that does not change when the code around it does:
// "github.com/fixhq/memguard.(*catcher).wait". Programs that check for leaked
// goroutines tell their checker to expect it by that name.
func (c *catcher) wait(f func(os.Signal)) {
	select {
	case caught := <-c.signals:
		f(caught)
		core.Exit(1)
	case <-c.retired:
	}
}

/*
CatchInterrupt is a wrapper around CatchSignal that makes it easy to safely handle receiving interrupt signals. If an interrupt is received, the process will wipe sensitive data in memory before terminating.

A subsequent call to CatchSignal will override this call.
*/
func CatchInterrupt() {
	CatchSignal(func(_ os.Signal) {}, os.Interrupt)
}
