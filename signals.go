package memguard

import (
	"os"
	"os/signal"
	"sync"

	"github.com/fixhq/memguard/core"
)

var (
	// Ensure we only start a single signal handling instance
	create sync.Once

	// Channel for updating the signal handler
	sigfunc = make(chan func(os.Signal), 1)

	// Channel that caught signals are sent to by the runtime
	listener = make(chan os.Signal, 4)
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

This function can be called multiple times with the effect that only the last call will have any effect.
*/
func CatchSignal(f func(os.Signal), signals ...os.Signal) {
	// Refuse arguments that cannot work now, at setup, and not when a signal arrives.
	if f == nil {
		core.Panic("<memguard::CatchSignal> the handler function is nil")
	}
	if len(signals) == 0 {
		core.Panic("<memguard::CatchSignal> no signals were given; name the signals to catch, for example os.Interrupt")
	}

	create.Do(func() {
		// Start a goroutine to listen on the channels.
		go func() {
			handler := func(os.Signal) {} // no-op until real handler is set
			for {
				select {
				case signal := <-listener:
					handler(signal)
					core.Exit(1)
				case handler = <-sigfunc:
				}
			}
		}()
	})

	// Update the handler function.
	sigfunc <- f

	// Notify the channel if we receive a signal.
	signal.Reset(signals...)
	signal.Notify(listener, signals...)
}

/*
CatchInterrupt is a wrapper around CatchSignal that makes it easy to safely handle receiving interrupt signals. If an interrupt is received, the process will wipe sensitive data in memory before terminating.

A subsequent call to CatchSignal will override this call.
*/
func CatchInterrupt() {
	CatchSignal(func(_ os.Signal) {}, os.Interrupt)
}
