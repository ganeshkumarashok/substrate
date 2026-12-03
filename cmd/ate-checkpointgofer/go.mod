module go.ate.dev/substrate/cmd/ate-checkpointgofer

go 1.27.3

toolchain go1.27.4

require (
	github.com/klauspost/compress v1.20.5
	go.ate.dev/substrate v0.0.0-00010101000000-000000000000
	golang.org/x/sys v0.49.0
	gvisor.dev/gvisor v0.0.0-20261102110059-1cea747efe8d
)

require (
	golang.org/x/exp v0.0.0-20260908205506-85c1c2202aba // indirect
	golang.org/x/time v0.16.0 // indirect
)

replace go.ate.dev/substrate => ../..
