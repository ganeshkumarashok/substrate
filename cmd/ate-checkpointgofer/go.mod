module go.ate.dev/substrate/cmd/ate-checkpointgofer

go 1.27.3

toolchain go1.27.4

require (
	golang.org/x/sys v0.48.0
	gvisor.dev/gvisor v0.0.0-20261102110059-1cea747efe8d
)

require (
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/time v0.15.0 // indirect
)

replace go.ate.dev/substrate => ../..
