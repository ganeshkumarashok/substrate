# ate-checkpointgofer

Substrate's lazy-restore checkpoint gofer (spec section 4): the sidecar
`runsc` forks (as `runsc-checkpointgofer`) to serve a restored sentry's three
checkpoint files - `checkpoint.img`, `pages_meta.img`, `pages.img` - over the
gVisor-internal `stateipc`/`urpc` protocol on fd 3, instead of the sentry
opening them directly.

This unit delivers **passthrough mode** (all three files served from a local
`restore_dir`), with unit tests, negative/security tests, and an end-to-end
test against gVisor's own `stateipc` client. **Remote mode** (fetching
`pages.img` lazily from the object-store plugin, through
`pkg/lazysnapshot`) is implemented in `remote.go` - see
[Remote mode](#remote-mode) below.

## Why a nested Go module

This directory is its own Go module
(`go.ate.dev/substrate/cmd/ate-checkpointgofer`), not part of the main
`go.ate.dev/substrate` module, because it needs to pin an exact
`gvisor.dev/gvisor` version: the `stateipc`/`urpc` wire protocol between
`runsc` and a checkpoint gofer is gVisor-internal and not guaranteed stable
across releases, so this binary must be built against **exactly** the gVisor
release the rest of the fleet runs (see
[Pinning the gVisor version](#pinning-the-gvisor-version)). Pulling that in
as a dependency of the main module would drag gVisor's own (large, fast-
moving) dependency graph into every build and `go vet ./...` of the rest of
Substrate. As a nested module:

- `go build ./...` and `go vet ./...` at the repo root never see this
  directory or its dependencies (Go only descends into a module boundary
  when asked to), so the main module's `go.mod`/`go.sum` are untouched by
  anything here.
- `replace go.ate.dev/substrate => ../..` (in `go.mod`) means this module
  builds against the *worktree's* copy of the main module, not a published
  version, which is what lets the integration phase add `remote.go` importing
  `go.ate.dev/substrate/pkg/lazysnapshot` without any further `go.mod`
  surgery - `go mod tidy` in this directory will just add the corresponding
  `require` line once something actually imports it.

Build and test it from this directory (or via `hack/build-checkpointgofer.sh`
for the packaged build):

```sh
cd cmd/ate-checkpointgofer
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./...   # fast local sanity check, any host OS
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./...
go vet ./...                                           # the portable files (argv.go, config.go,
go test ./... -race                                    # stats.go, remote.go) build & test on darwin too

# Real Linux test run (openat2, prctl, the real gVisor stateipc wire protocol):
docker run --rm \
  -v "$(git rev-parse --show-toplevel)":/src \
  -v "$HOME/go/pkg/mod":/go/pkg/mod \
  -w /src/cmd/ate-checkpointgofer \
  golang:1.27 \
  sh -c '
    # Everything except the tests that spawn a real run() subprocess, with
    # -race: see "hardenSelf and -race do not mix" below for why those few
    # tests are split into a second, CGO_ENABLED=0 invocation instead.
    go test ./... -v -race -count=1 -skip "TestRunHardensBeforeAnythingElse|TestRunEndToEnd$|TestRunFailsOnMissingEnvVar|TestRunOversizedGCSOptsFDStillServes" &&
    CGO_ENABLED=0 go test ./... -v -count=1 -run "TestRunHardensBeforeAnythingElse|TestRunEndToEnd$|TestRunFailsOnMissingEnvVar|TestRunOversizedGCSOptsFDStillServes|TestHelperProcessRun"
  '
```

### `hardenSelf` and `-race` do not mix

`hardenSelf` (main.go) sets `PR_SET_NO_NEW_PRIVS` across every OS thread with
`syscall.AllThreadsSyscall`, which the Go runtime refuses (`ENOTSUP`)
whenever the binary has cgo support compiled in - cgo-created threads aren't
in the runtime's own thread list, so it cannot promise "every thread" once
any can exist outside that list. `go test -race` forces `CGO_ENABLED=1` (the
race detector is itself cgo-based); there is no flag that gets both `-race`
and `CGO_ENABLED=0` in the same test binary. This is a real, permanent
property of `AllThreadsSyscall`, not a bug to work around: production builds
are always `CGO_ENABLED=0` (`hack/build-checkpointgofer.sh`), so this never
fires outside of a `-race` test run.

The four tests this actually touches - `TestRunHardensBeforeAnythingElse`,
`TestRunEndToEnd`, `TestRunFailsOnMissingEnvVar`,
`TestRunOversizedGCSOptsFDStillServes` (main_test.go) - all re-exec this test
binary as a child process (`TestHelperProcessRun`) to call the real `run()`,
including the real `hardenSelf`; under `-race` that child would always fail
with "operation not supported", for a reason that has nothing to do with
whatever the test is actually checking. They are run instead, once, in a
second `CGO_ENABLED=0` invocation with `-race` left off (matching the only
configuration `hardenSelf` is ever used in for real), while the race run
above `-skip`s them. Every other test in this package - including
`TestNewRemoteFileDefaultFailsClosed`/`TestNewRemoteFileDefaultNeverLeaksCapability`,
which call `newRemoteFile` directly rather than through a child process - is
unaffected and still runs under `-race`.

`main.go`, `main_unsupported.go`, `main_test.go`, `server.go`,
`server_test.go`, and `e2e_test.go` carry a `//go:build linux` (or `!linux`)
constraint, since this binary only ever runs as a `runsc` sidecar on Linux
and several of its dependencies (`openat2`, `prctl`, gVisor's
`stateio`/`stateipc`) are Linux-only. `argv.go`, `config.go`, `stats.go`,
`release.go`, and `remote.go` (and their tests) are plain Go with no
OS-specific calls, so they build and test on any platform - that's what let
this unit's non-syscall logic be iterated on and raced on darwin directly,
with the Linux-only pieces verified in Docker.

## Pinning the gVisor version

The pin is **one line**, the `require` directive in `go.mod`:

```
require gvisor.dev/gvisor v0.0.0-20261102110059-1cea747efe8d
```

To bump it for a new gVisor release, replace that one version string (and
re-run `go mod tidy` in this directory to refresh `go.sum`) - there is no
second place that needs to agree with it. (`gvisorModuleVersion()` in
`version.go` reads the pinned version back out of the binary's embedded
module build info at runtime, specifically so that logging it can never
drift from this line.)

### How the pin was resolved

gVisor publishes Go-module-compatible source on a `go` branch (currently
hosted at `github.com/gvisor/gvisor`, which `gvisor.dev/gvisor`'s vanity
import path redirects to - the project moved off `github.com/google/gvisor`
at some point before this was written; `git ls-remote
https://github.com/google/gvisor.git` now 404s, and
`https://proxy.golang.org/gvisor.dev/gvisor/@latest` reports an `Origin.URL`
of `https://github.com/gvisor/gvisor`). That branch is a continuously
rewritten, path-filtered mirror of gVisor's main history (Bazel-only files
dropped, so it has a `go.mod`), periodically re-merged from `master` by an
automated commit titled `Merge release-<tag>[-<N>-g<hash>] (automated)`.

This unit needs the `go`-branch commit for exactly the release tag
`release-20261102.0`, which the task specified by its dereferenced commit
hash on `master`: `7a675ac66a1e2357abdaa6cccedabcd3cce9aa5c` (confirmed via
`git ls-remote --tags https://github.com/google/gvisor.git`, which still
302-redirects tag lookups correctly even though plain clones/API calls to
that org now fail outright).

Steps, reproducible with just `curl`/`git` and no gVisor checkout:

1. Found the exact `master` commit for the release tag:

   ```sh
   git ls-remote --tags https://github.com/google/gvisor.git | grep release-20261102.0
   # 2cc7c1fd9dfde4f44d4abce810d8579f409322a9  refs/tags/release-20261102.0
   # 7a675ac66a1e2357abdaa6cccedabcd3cce9aa5c  refs/tags/release-20261102.0^{}
   ```

2. Searched the `go` branch's commit history (via the GitHub REST API,
   `repos/gvisor/gvisor/commits?sha=go&since=...&until=...`, since
   unauthenticated commit *search* - `/search/commits` - 422s against this
   repository) for the automated merge commit whose message names that
   master commit:

   ```
   1cea747efe8d81d69ec1fb06199d7f166b82912e  2026-11-02T11:00:59Z
     Merge release-20261026.0-250-g7a675ac66 (automated)
   ```

   The `-250-g7a675ac66` suffix is `git describe`'s way of saying "250
   commits past the nearest earlier tag, at this abbreviated hash" - the
   describe was evidently run before `release-20261102.0` itself had been
   tagged on `master`, so it named the previous release instead, but the
   abbreviated hash `g7a675ac66` is an unambiguous prefix of our target
   commit. The commit's two parents confirm it directly: one is the prior
   `go`-branch head, the other is `7a675ac66a1e2357abdaa6cccedabcd3cce9aa5c`
   itself (`repos/gvisor/gvisor/commits/1cea747e...` →
   `parents: [..., "7a675ac66a1e2357abdaa6cccedabcd3cce9aa5c"]`) - i.e. this
   is precisely the commit that merged our release commit into the `go`
   branch, which is what "the `go` branch commit that corresponds to
   release-20261102.0" means.

3. Computed the Go pseudo-version from that commit's own metadata (Go's
   pseudo-version format for a commit with no reachable semver tag:
   `v0.0.0-<committer-date, UTC, yyyymmddhhmmss>-<first 12 hex chars of the
   commit hash>` - verified against a live example from
   `proxy.golang.org/gvisor.dev/gvisor/@latest` before relying on it for a
   commit the proxy couldn't fetch directly, which timed out, below):

   ```
   commit:         1cea747efe8d81d69ec1fb06199d7f166b82912e
   committer date: 2026-11-02T11:00:59Z  ->  20261102110059
   first 12 hex:   1cea747efe8d
   pseudo-version: v0.0.0-20261102110059-1cea747efe8d
   ```

4. Confirmed the module resolves and builds: `go mod tidy` in this directory
   with that `require` line downloaded `gvisor.dev/gvisor@v0.0.0-...` and its
   (small, thanks to Go's module graph pruning - gVisor's own `go.mod`
   declares `go 1.27.3`) transitive closure (`golang.org/x/sys`,
   `golang.org/x/exp`, `golang.org/x/time`) without needing anything else
   gVisor itself requires (containerd, cloud SDKs, etc. - none of that is
   reachable from the packages this binary actually imports), and `go build
   ./...` / `go vet ./...` (`GOOS=linux`) succeeded. Fetching that exact
   revision's `.info` directly from the module proxy
   (`proxy.golang.org/gvisor.dev/gvisor/@v/<hash>.info`) timed out (the proxy
   has to clone and compute it on first request, for a commit nobody had
   asked for yet); `go mod tidy` resolving the same version string from a
   plain `require` line is what's actually needed day to day; the pseudo-
   version above is what it resolved to.

## Config: `ATE_LAZY_RESTORE`

Decoded strictly (`json.Decoder.DisallowUnknownFields`, a 64 KiB size cap
checked before decoding, per-field length caps, full structural validation)
by `parseConfig` in `config.go`, then the environment variable is unset. See
spec section 4 for the production shape:

```json
{
  "v": 1,
  "restore_dir": "/run/ate-lazy/<uid>/restore",
  "socket": "/var/lib/ate/objectstore-read/read.sock",
  "cert_sha256": "<hex>",
  "session": "<id>",
  "capability": "<base64url>",
  "files": {
    "pages.img": {"data": "pages.img.zstd", "index": "pages.img.zidx", "index_sha256": "<hex>"}
  },
  "stats_path": "/run/ate-lazy/<uid>/stats.json"
}
```

### `passthrough` (test-only field)

`config.Passthrough` (`"passthrough": true`) is **not** part of the
production atelet/ateworker contract. It forces every file to be served from
`restore_dir`, without needing a real plugin read session. Production
restores never need to set it: passthrough is already implied whenever
`files` is empty or absent, which is exactly what a non-lazy restore (or a
restore of a snapshot with no `pages.img` index) looks like. It exists purely
so integration tests, and operators debugging a stuck restore, can exercise
or force the gofer's local-file path directly.

### Stats JSON (`stats_path`)

If set, `Destroy` writes an indented JSON document there (mode 0600) when
the gofer shuts down - see `stats.go`:

```json
{
  "version": "<ate-checkpointgofer build version>",
  "gvisor_version": "<pinned gvisor.dev/gvisor module version>",
  "passthrough": false,
  "started_at": "2026-...Z",
  "ended_at": "2026-...Z",
  "files": {
    "checkpoint.img": {"source": "local", "size_bytes": 1234, "opened": true},
    "pages.img": {
      "source": "remote", "size_bytes": 5678, "opened": true,
      "remote": {
        "fetches": 42, "fetched_bytes": 3145728, "frames_decoded": 40,
        "cache_hits": 2, "digest_failures": 0, "bytes_served": 5678,
        "first_fetch": "2026-...Z", "first_read_at": "2026-...Z", "last_byte_at": "2026-...Z"
      }
    }
  }
}
```

This is operational visibility (what was served from where, and whether
anything failed to open) for ateworker-gvisor to log after `runsc wait
-restore` (spec section 5) - not a byte-accurate transfer ledger (that's
`pkg/lazysnapshot`'s `Stats()` and the plugin read server's own logs, per
spec sections 2 and 3.2), though a remote file's `remote` object is exactly
that `Stats()` (fetches, fetched_bytes, frames_decoded, cache_hits,
digest_failures, first_fetch) plus the three fields `Stats()` itself does not
track: `bytes_served` (bytes actually handed back to the sentry through
`ReadAt` - not the same as `fetched_bytes`, compressed bytes pulled over the
wire, once caching and frame coalescing are accounted for),
`first_read_at`, and `last_byte_at`. It never contains file contents,
digests of file contents, or the capability (S8). `remote` is populated at
`Destroy` time (`writeStats` in server.go), after every reader has already
been closed - closing a `*lazysnapshot.ReaderAt` does not clear its
counters, so this is still the run's final tally, not a snapshot frozen
early.

## Remote mode

`remote.go` implements remote (lazy) reads: `newRemoteFile` builds a
`pkg/lazysnapshot`-backed `remoteFile` for a configured checkpoint file
(today, only ever `pages.img` - spec section 1), behind the same seam
`server.go` has always called through:

```go
type remoteFile interface {
    io.ReaderAt
    Size() int64
    Close() error
}

var newRemoteFile = func(ctx context.Context, cfg remoteFileConfig) (remoteFile, error) {
    // production: see below.
}
```

`server.go`'s `openRemote` calls `newRemoteFile`, then wraps the result in
`stateio.NewIOReader(rf, 4<<20, 1024, 16)` exactly as spec section 4
specifies, and records it in `goferServer.remoteFiles` so `writeStats` can
query its final stats at shutdown. `remoteFileConfig` carries the
session/capability/socket/cert fields from `ATE_LAZY_RESTORE` (already
hex/base64-decoded, so `remote.go` never has to re-parse or re-validate
them) plus the specific file's data and index object names and index digest.

**One shared session per process.** `ATE_LAZY_RESTORE` carries exactly one
`socket`/`cert_sha256`/`session`/`capability` tuple - one `OpenReadSession`
call's capability, scoped by the plugin to the file(s) it authorized - so
every remote file this process ever opens shares one
`lazysnapshot.HTTPFetcher`. `acquireSession`/`remoteSession.release`
refcount it: the first `newRemoteFile` call builds it, the last `Close()`
tears it down (sending the plugin session's `DELETE`), and nothing in
between does. A second, *different* session tuple requested while one is
still held is refused outright (an internal-error path that should be
unreachable in production, since atelet only ever issues one capability per
restore) rather than silently replacing a session other open remote files
still depend on.

**Fetching the index.** The index object's exact size is not in config
(spec section 4). `fetchAndParseIndex` fetches exactly
`pkg/lazysnapshot.HeaderBytes` first, computes the object's full length from
it (`lazysnapshot.IndexLength` - see `pkg/lazysnapshot/indexlen.go`), and
fetches exactly the remainder in a second bounded range read, then
`lazysnapshot.ParseIndex`s the result against `cfg.IndexSHA256` (never the
object's own, potentially-tampered claim about itself - S3). A digest
mismatch, a truncated fetch, or a plugin/socket error at any point is
returned as an error: `newRemoteFile` always fails closed (S7), and no error
path here ever includes `cfg.Capability`'s bytes (S1, S8).

**Reading, and stats.** `newRemoteFile` wraps the parsed index and the
shared session in `lazysnapshot.NewReaderAt(idx, fetcher, cfg.DataObject,
lazysnapshot.ReaderOptions{})` (the package's own defaults: 8 MiB fetch
coalescing, 32 MiB decoded-frame cache, 3 retries), and the resulting
`httpRemoteFile` tracks the three timings `pkg/lazysnapshot.Stats()` does not
(`first_read_at`, `last_byte_at`, `bytes_served`) alongside it. `Close`
closes the `ReaderAt` and releases the shared session; `Stats()`
(`remoteFileStatsProvider`, queried by `writeStats` through a type
assertion, so `fakeRemoteFile` in the tests below never needs to implement
it) returns both together as `remoteFileStats`.

`remote_test.go` exercises all of the above (`fetchAndParseIndex` against a
real index built with `pkg/lazysnapshot.IndexBuilder`, session sharing and
refcounting across two remote files, stats/timings after a real decoded
read, the conflicting-session refusal, and - via `newHTTPFetcher`, a second
seam for substituting a fake in-memory session fetcher - the whole of
`newRemoteFile` without a real socket) without a real plugin. `remote.go`
has no gVisor or OS-specific dependency, so it (and `remote_test.go`) build
and test on every platform, same as before. `server_test.go`/`e2e_test.go`'s
`fakeRemoteFile` (substituted through `newRemoteFile` itself, unaffected by
any of the above) continues to exercise `server.go`'s side of the seam -
construction, config plumbing, close-on-reader-close, and, in
`e2e_test.go`, a full round trip through the real `stateipc` wire protocol -
without needing a real `pkg/lazysnapshot` session either.

`remote_e2e_test.go` goes one step further: a real end-to-end test, through
the real gVisor `stateipc`/`urpc` client, of remote mode with nothing
substituted - the real `newRemoteFile`, a real TLS connection over a real
Unix socket (an `httptest.Server` with its `Listener` swapped for one
listening on that socket), and a real indexed object. Its `fakePluginServer`
stands in for the real plugin's read server (`internal/objectstoreplugin`,
a different Go module this one cannot import) with just enough of its HTTP
surface - a ranged `GET` per object, a `DELETE` that ends the session, one
capability that authorizes - for `lazysnapshot.HTTPFetcher` to accept it.
`TestRemoteModeEndToEndThroughRealSockets` reads `pages.img` back whole and
checks it byte for byte against the source, alongside the other two files
served locally from `restore_dir` in the same restore, and checks the
session's `DELETE` fired once the file closed.
`TestRemoteModeEndToEndFailsClosedOnBadCapability` configures a capability
the (fake) plugin never issued and checks `OpenRead` fails promptly over the
wire (S7) rather than hanging or retrying forever.

Note: today only `pages.img` is ever configured as a remote file (spec
section 1: only `pages.img` is indexed), but nothing in `goferServer` or the
seam assumes that - `remoteConfigFor` in `server.go` looks up any requested
name in `cfg.Files`.

## Local (passthrough) reader settings

`openLocal` in `server.go` opens files in `restore_dir` via
`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS,
O_RDONLY|O_CLOEXEC)` and rejects anything that isn't a regular file
afterwards:

- `pages.img`: `stateio.NewPagesFileFDReaderDefault(fd, cpus)` - 4 MiB reads,
  `min(12, max(4, cpus))` parallel, exactly as spec section 4 item 3
  specifies and exactly what runsc's own local (non-gofer) restore path uses
  for the pages file (`runsc/boot/controller.go`,
  `getRestoreReadersForLocalCheckpointFiles`). `cpus` is `runtime.NumCPU()`:
  the gofer runs in the sandbox's own cgroup (spec section 4 process
  hygiene), so this should approximate the sandbox's CPU allocation; there is
  no way for a separate sidecar process to read the sentry's own
  `applicationCores` directly.
- `checkpoint.img` and `pages_meta.img`: `stateio.NewFDReader(fd, 8<<20, 1,
  4)`. The spec only says "buffered appropriately" for these two; 8 MiB
  matches the 8 MiB `stateio.BufReader` the sentry already wraps *its* side
  of the connection in for both files (`getRestoreReadersForCheckpointGofer`
  in `runsc/boot/controller.go`), so each of the client's buffered reads
  becomes exactly one of ours, with a little parallelism headroom since the
  client only ever has one buffered read outstanding at a time for these
  sequentially-read files.

## Packaging

`hack/build-checkpointgofer.sh` cross-compiles this nested module
(`CGO_ENABLED=0`, required by `setNoNewPrivsAllThreads` above, in addition to
being what a static, distroless-friendly binary needs) for every
architecture in `GOARCHES` (default `amd64 arm64`, matching `.ko.yaml`'s
`defaultPlatforms`), embedding the build version with `-X main.version=...`
(read back at runtime by `version.go`'s `version`, logged on startup and
written into `stats.json`):

```sh
hack/build-checkpointgofer.sh            # builds amd64 and arm64
GOARCHES=arm64 hack/build-checkpointgofer.sh   # builds just arm64
```

Each architecture is written to its own gitignored path,
`cmd/ateworker-gvisor/kodata/ate-checkpointgofer-<arch>`, plus a plain,
unsuffixed `cmd/ateworker-gvisor/kodata/ate-checkpointgofer` that is always a
copy of the **amd64** build. `ko` packages `cmd/ateworker-gvisor`'s `kodata`
directory verbatim into every platform image named in `.ko.yaml`'s
`defaultPlatforms` - it has no notion of a per-platform kodata file, unlike
`go build`, which already produces a distinct binary per `GOARCH`. One
shared, unsuffixed path can therefore only ever be correct for one of the
two platforms `ko` builds `ateworker-gvisor` for; this script's
per-architecture files exist so that whichever one is actually right for a
given image build is available under its own name rather than one
architecture's binary silently landing in the other's image. The plain
`ate-checkpointgofer` name is kept pointing at amd64 specifically because
every ateworker-gvisor node pool today is amd64 (this script's own earlier,
single-architecture revision only ever produced that path), so nothing that
already looks for it there needs to change; `ate-checkpointgofer-arm64` is
there, under its own name, for whenever that changes.

Making the arm64 build - or the right architecture generally, by
`runtime.GOARCH` - actually reach a restoring sandbox (choosing between
`ate-checkpointgofer` and `ate-checkpointgofer-<arch>` when creating the
`runsc-checkpointgofer` symlink `GVISOR_SIDECAR_BINARIES_DIR` expects, spec
section 5) is ateworker-gvisor Go code, which this script and this unit do
not touch; see "Known deviations / open items" below.

## Binary size (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`)

```
go build -ldflags "-X main.version=..."        -> 7.48 MB
go build -ldflags "-s -w -X main.version=..."  -> 4.96 MB  (hack/build-checkpointgofer.sh does not strip, to keep stack traces useful; add -s -w there if image size matters more)
```

## GVISOR_ENFORCE_RELEASE (runsc/gofer version-skew check)

Spec section 4: "runsc passes `GVISOR_ENFORCE_RELEASE=<its version>` (or
`skip:<v>`) to every sidecar: the gofer must refuse to start unless it names
the release it was built against (fail closed on runsc/gofer skew)." This
mirrors `gvisor.dev/gvisor/runsc/gvisorbinaries`'s own
`VerifyMatchingRelease`/`enforceReleaseEnv` mechanism, which exists
specifically because the `stateipc`/`urpc` wire protocol between `runsc` and
a checkpoint gofer is gVisor-internal and not guaranteed stable across
releases - a mismatched gofer that silently starts serving requests anyway is
exactly the failure mode this check exists to convert into a hard, obvious
error (S7).

`checkGVisorRelease` (`release.go`) reads `GVISOR_ENFORCE_RELEASE`, is called
from `run()` (`main.go`) right after argv parsing and logging are set up (and
before fd 4 is drained or `ATE_LAZY_RESTORE` is read), and compares it against
`gvisorRelease` (`version.go`) - a release-label string (e.g.
`"release-20261102.0"`) kept right next to the `gvisor.dev/gvisor` pin in
`go.mod`; bump both together when the pin changes. Semantics match upstream's
`VerifyMatchingRelease` for the "called by a sidecar" case: unset is a
warning, not a failure (upstream: "should only happen when sidecars are
launched by hand, which is never supported"); `SKIP`/`SKIP:<release>` and
`TESTONLY_SKIP[:<release>]` disable enforcement (logged); any other value
must match `gvisorRelease` exactly, or `run()` returns a non-zero exit code
with a clear log line (not a panic - see `checkGVisorRelease`'s doc comment
for why). See `release_test.go` for unit tests of every case and
`TestRunFailsOnGVisorReleaseMismatch` in `main_test.go` for confirmation that
it is actually wired into `run()`.

## Known deviations / open items

- Spec section 5 says the gofer binary "ships ... at
  `/usr/local/bin/ate-checkpointgofer`"; the task that produced this unit
  instead asked for `hack/build-checkpointgofer.sh` to place it at
  `cmd/ateworker-gvisor/kodata/ate-checkpointgofer`, for `ko`'s kodata
  convention to copy into the image (under `/var/run/ko`) - see
  [Packaging](#packaging). Reconciling the `runsc-checkpointgofer` symlink
  target in `/run/ate-lazy/<uid>/sidecars/` is ateworker-gvisor Go code,
  which this unit does not touch.
- `--debug-log-fd` is parsed (so argv parsing accepts it) but not wired to a
  separate log stream; everything ate-checkpointgofer logs today is low-
  volume enough to not need a separate debug channel. `--log-fd`, if given,
  gets everything.
- No fuzz target for argv parsing: argv comes from `runsc`, a trusted parent
  process, not from a socket/bucket/peer (design doc section 7.5's fuzzing
  requirement is scoped to parsers that see untrusted-origin bytes).
  `FuzzParseConfig` in `fuzz_test.go` fuzzes `ATE_LAZY_RESTORE` decoding
  anyway, as defense in depth, even though it technically comes from
  ateworker (trusted in the design's threat model) rather than a remote
  peer.

## Adversarial review findings (fixed)

An adversarial review of this unit found five real issues, all fixed (see
git history for this directory):

- **GVISOR_ENFORCE_RELEASE was entirely unimplemented** - see
  "GVISOR_ENFORCE_RELEASE" above.
- **hardenSelf ran too late**: `run()` used to call `hardenSelf` (S1, S8's
  `PR_SET_DUMPABLE=0`) only after argv parsing, draining fd 4, and reading
  the capability out of `ATE_LAZY_RESTORE` into memory - an avoidable window
  during which this process was just as dumpable/ptraceable as any
  freshly-exec'd one, with the capability already resident. `hardenSelf` is
  now unconditionally `run()`'s first statement (see its doc comment in
  `main.go`); `TestRunHardensBeforeAnythingElse` in `main_test.go` regression-
  tests the ordering.
- **restore_dir's own directory entry had no symlink protection**, unlike
  every file inside it (`openLocal`'s `RESOLVE_NO_SYMLINKS`): a restore_dir
  swapped for a symlink before the gofer starts would have been followed
  silently, rooting every subsequent `RESOLVE_BENEATH` open at the symlink's
  target. Fixed by `openRestoreDir` in `server.go` (same discipline, scoped to
  restore_dir's leaf path component only - see its doc comment for why not the
  whole path).
- **main.go's `run()` had zero test coverage.** `main_test.go` now drives
  `run()` end to end (argv -> config -> hardening -> serving) by re-executing
  this test binary as a disposable child process (see its file-level doc
  comment for why a child process, not an in-process call).
- **`writeStats` followed a pre-existing symlink at `stats_path`** (low
  severity: an actor-private path), unlike every other filesystem write in
  this unit. Fixed by `writeFileNoFollow` in `server.go`.
