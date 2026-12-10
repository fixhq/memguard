# Examples

In this directory are some useful and interesting code samples both for writing effective code using the library and for learning or exploratory purposes. Exploits and proof-of-concepts are also welcome.

Packages are able to import one another. This allows us to build up modules of functionality that work together to create more complex systems.

The examples are a Go module of their own, `github.com/fixhq/memguard/examples`, with a `replace` that points at the library in the parent directory. That keeps what the examples depend on out of the requirements of everything that imports memguard. Run `go` commands for the examples from inside this directory.

## Adding a package

1. Create a directory for your program and populate it with code. Check an existing module for guidance if needed.

2. Add test code and benchmarks.

   The programs can then be run individually with

   ```bash
   cd examples
   go test -v -race ./module_name
   ```

   or one after the other

   ```bash
   cd examples
   go test -v -race ./...
   ```

3. Add your program to the end of the [packages](#packages) section of this document.

## Licensing

You own your intellectual property and so you are free to choose any license for your program. To do this, add a license header to the top of your source files.

## Packages

0. [`Apache-2.0`] [socketkey](socketkey) :: Streaming multi-threaded client->server transfer of secure data over a socket.
1. [`Apache-2.0`] [casting](casting) :: Some examples of representing the data in allocated buffers as different types.
2. [`Apache-2.0`] [stdin](stdin) :: Reading from standard input directly into a guarded memory region and then sealing it.
3. [`Apache-2.0`] [stream](stream) :: Some examples of working with Stream objects which encrypt data in memory.
4. [[`#132`](https://github.com/awnumar/memguard/issues/132)] [deadlock](deadlock) :: Reproductions from an upstream issue about crashes and hangs when memory cannot be locked. The hang is fixed in this fork and tested by `TestLockFailurePanicsInsteadOfHanging`.
5. [`Apache-2.0`] [streams](streams) :: Placeholder. The package is an empty stub.
