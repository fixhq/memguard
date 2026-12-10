module github.com/fixhq/memguard/examples

go 1.27

require (
	github.com/fixhq/memguard v0.0.0
	golang.org/x/sys v0.51.0
	lukechampine.com/frand v1.5.1
)

require (
	github.com/fixhq/memcall v0.2.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
)

replace github.com/fixhq/memguard => ../
