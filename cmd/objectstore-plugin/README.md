# objectstore-plugin

The in-tree object-store plugin. It serves the `objectstore.v1` API over a Unix
socket as a sidecar: `node` next to atelet, moving snapshot files and sandbox
assets, and `control` next to ate-api-server, copying and deleting whole
snapshots. `ATE_STORAGE_BACKEND` picks GCS, the default, or S3. See
`docs/concepts/architecture.md` for where it sits.

## Per-actor snapshot credentials on GCS

On GCS, `control` mode also serves a credential exchange, when
`--exchange-listen` is set: the node plugin presents the JWT atelet handed it
with a transfer and receives a GCS access token limited to that actor's
snapshot prefixes, read-write on its own and read-only on the tag it was
created from. The exchange is private to this plugin, defined in
`internal/proto/objectstoreexchangepb`.

On the node side, `node` mode on GCS dials that exchange, at
`--exchange-address` through the ate-api-server Service, verified with
`--exchange-ca-file` and `--exchange-server-name`. Each `FetchSnapshot` or
`UploadSnapshot` runs on a storage client built with the actor's token over a
shared HTTP/2 transport pool. The token and the client are cached under the JWT
they were obtained for, never under a claim read out of it, while at least
twenty minutes remain. A client that leaves the cache is not closed, so an
in-flight transfer finishes on the shared pool. A request GCS refuses with a
cached token is retried once with a token the exchange re-derives, and a second
refusal is `PERMISSION_DENIED`. A transfer without `actor_jwt` is
`INVALID_ARGUMENT` on GCS. S3 ignores the field and transfers with the pod's
own credentials.

The JWT is the one ate-api-server mints for atelet through
`WorkerService.MintWorkerActorJwt`, with the audience named on the
`actor_jwt` proto field. Its shape is defined in `internal/actoridjwt`, and
the exchange accepts only the worker-for-actor kind, never an actor's own
token. The exchange fetches the issuer's public keys through OpenID Connect
discovery at `<issuer>/.well-known/openid-configuration`, at sidecar start
and then as `oidcjwt.Verifier` refreshes them. An issuer it cannot reach
fails the exchange with `UNAVAILABLE`.
The issuer's certificate must verify against the CA bundle
`--actor-jwt-issuer-ca-file` names, by default the service DNS trust bundle.
For an issuer whose host ends in `.svc`, only that bundle is trusted. For any
other issuer, the system roots are trusted too. The sidecar re-reads the bundle when it changes, so a rotated bundle
takes effect without a restart. If a re-read fails, it keeps the last bundle
and logs a warning. If the issuer's certificate does not verify at start, the
sidecar exits. Any other error at start is logged, and the sidecar serves and
fetches again on the next exchange.

Four packages behind the exchange know no storage provider and are what a
provider's own plugin binary reuses. The rest is this binary's.

Reusable by every provider:

- `internal/objectstoreplugin/actorauthz`: the checks every exchange applies
  before it issues a credential, built on the three below.
- `internal/oidcjwt`: verifies the JWT against the issuer's published keys.
- `internal/objectstoreplugin/actorlookup`: fetches the actor over the
  loopback, refuses a recreated one.
- `internal/objectstoreplugin/actorscope`: turns the actor's status into
  grants, read-write on its own prefix, read-only on its tag.

This binary's, GCS and S3:

- `internal/objectstoreplugin`: the node, asset and control plugins behind the
  socket, and the `Credentials` seam a transfer gets its storage client from,
  the pod's own on S3.
- `internal/proto/objectstoreexchangepb`: the private wire format between the
  node and control sidecars.
- `internal/objectstoreplugin/exchange`: the handler, and the `Issuer` interface
  that is the seam between its backends.
- `internal/objectstoreplugin/gcsboundary`: grants to Credential Access Boundary
  rules.
- `internal/objectstoreplugin/gcsissuer`: the GCS `Issuer`, one STS exchange
  per source token, local minting, an STS exchange per actor for a boundary
  too large to mint locally, and the token cache.
- `internal/proto/clientsideboundarypb`: the Credential Access Boundary
  `gcsissuer` encrypts into each token, in Google's format.
- `internal/objectstoreplugin/exchangeclient`: the node side on GCS, the
  exchange call and the cache of tokens and storage clients per JWT. The
  `Credentials` interface in `internal/objectstoreplugin` is its seam.
- `cmd/objectstore-plugin`: the binary and its wiring.

S3 has no issuer: its node plugin ignores the JWT and transfers with the
pod's own credentials, and the exchange answers `UNIMPLEMENTED` there. A
provider other than these two brings its own binary, with its own exchange
handler and proto shaped for its credential, its own issuer and storage
client. In this repository it imports the four reusable packages. Outside it,
it imports `pkg/objectstore/actorauthz`, which runs the same checks and returns
the grants with each prefix as a URI ending in `/`.

## Upload memory

The node plugin shares one upload memory budget across all snapshot requests.
`--upload-memory-budget` accepts a Kubernetes quantity and defaults to `512Mi`.
Uploads wait before allocating compressor or backend buffers. Waiting requests
cancel with their RPC, and failed uploads release their reservations after their
compression and upload workers stop.

Reservations cover parallel compression input buffers, queued compressed frames,
zstd state, and the storage client's upload buffers. GCS range uploads reserve
serial encoders and resumable-upload buffers together. Large files reduce their
compression or range parallelism to fit the budget; file size does not need to fit
in memory. The sparse format and download readers are unchanged.

With the current buffer sizes, the minimum budget is `384Mi` for GCS and `224Mi`
for S3. Startup rejects smaller values. Each upload reserves for the path it
takes: on GCS, a file split into range parts reserves only those parts, sparse
files with less than `8Mi` of populated data scale their compression chunk
buffers down to `1Mi`, and an object whose stream is bounded below one request
(`64Mi`) sizes both its lookahead and single-request chunk buffer to that
bound instead of the composite-upload buffers. Unbounded streamed objects still
reserve for a composite upload, even when they ultimately fit in one request.
Raise the budget to trade memory for more simultaneous uploads.

The budget is **not a process memory limit**. The Go runtime, garbage awaiting
collection, connections, downloads, and asset transfers need additional memory.
Size the sidecar's Kubernetes memory request and limit for those costs as well;
the existing `128Mi` request is not a bound on its usage. If setting `GOMEMLIMIT`,
leave headroom below the container limit for memory outside the Go heap.

A manifest included with data files is uploaded only after all those files
succeed. The existing two-RPC flow (data, then manifest) also uses the same
budget; a manifest small enough for one request reserves only that request's
buffers.

## Lazy-restore read sessions

`node` mode also implements `OpenReadSession`/`CloseReadSession`
(`api/objectstore/v1/objectstore.proto`): a caller on the plugin's own node
socket (atelet) authorizes a session exactly as it authorizes `FetchSnapshot`,
and gets back a capability good on a second, separate server, `readserver.go`.

That server is disabled by default. Setting `--read-socket` (for example
`/var/lib/ate/objectstore-read/read.sock`, the path worker pods and atelet
both reach under the shared `/var/lib/ate` directory) starts it: TLS 1.3 only,
a fresh in-memory ECDSA P-256 self-signed certificate every start (never
written to disk; callers pin its SHA-256 rather than validating a chain), and
two routes, a ranged `GET` of one session's objects and a `DELETE` that closes
one. It shares the node plugin's storage client and credentials, through a
local `rangeGetter` interface the S3 and GCS clients implement; a backend that
does not reserves the socket but fails every read with an internal error,
never a silent full download. Leaving `--read-socket` empty makes
`OpenReadSession` answer `UNIMPLEMENTED`, the same signal an older plugin
without the RPC at all gives, so atelet's fallback to a full restore needs no
separate check for "supported but not configured".

The server drains on the same `SIGTERM` as the socket: in-flight reads get a
short grace period before the process exits.

See `pkg/lazysnapshot` for the client side (`NewHTTPFetcher`), and the design
doc's §7.3 for the threat model this implements.

### Indexed uploads (`index_files`)

`UploadSnapshot`'s `index_files` (a subset of `files`) additionally builds a
`<file>.zidx` frame index next to `<file>.zstd`, via
`objectstorage.Uploader.SendFileIndexed`, and reports `sha256(index)` in the
response's `index_sha256`, keyed by file name — the digest atelet stores in
the manifest so a restoring gofer can verify the index before trusting it
(spec §1, §S3). An `index_files` entry outside `files`, naming the manifest,
or duplicated is `INVALID_ARGUMENT`. Order, per spec §1, is the data object,
then its index, then (unchanged) the manifest last; `uploadIndexed` runs both
uploads for one file inside a single credential-retry attempt (`transfer.do`),
so a credential refusal retries the data object and its index together, never
one against the other's attempt (`SendFileIndexed`'s own doc comment: an index
must only ever describe the bytes its own call just wrote).

`--lazy-frame-size` (default `1Mi`) sets the zstd frame size `SendFileIndexed`
cuts for an indexed file, as a Kubernetes quantity, clamped to
`SendFileIndexed`'s own `[1Mi, 8Mi]` bounds. 1 MiB (vs. the 8 MiB a
non-indexed upload uses) costs about 0.02–0.03% worse compression on
realistic memory-image content (measured by
`TestCompressionRatioByFrameSize`, `pkg/objectstorage`) in exchange for
roughly 8x finer demand-fetch granularity during a lazy restore.

#### The ranged/parallel-part upload path, and why `SendFileIndexed` not using it is not a gap for this install

`SendFile` (today's non-indexed path) can upload a large sparse file as
several range-parallel streams composed server-side afterward
(`sparseFilePutter`/`PutSparseFile`, `pkg/objectstorage/gcssparse.go`,
`gcscompose.go`), each compressing and sending its own byte range of the
source concurrently. `SendFileIndexed` deliberately never takes that path (see
its own doc comment): assembling one coherent frame index from several
concurrently-written, independently-retriable parts is solvable in principle
(each part's compression is deterministic for identical input and settings;
an index built from each part's *final successful* attempt, in part order,
would describe the composed object), but it is nontrivial to get right and
worth doing only where it actually costs upload throughput.

**It costs nothing on this install's backends.** `sparseFilePutter` is
implemented by `gcsClient` only (`pkg/objectstorage/gcssparse.go`); `s3Client`
(`pkg/objectstorage/s3.go`) does not implement it, and has no analogous
range-parallel-compression path at all — on S3, `SendFile` already always goes
through the single-compressed-stream path (`sendStreamingZstd`, piped into the
AWS SDK's own multipart *upload* concurrency, which parallelizes sending
already-compressed bytes, not compressing them). Since our benchmark backend
is S3 (via s3proxy, fronting Azure Blob) and rustfs (also served through
`s3Client` — see `s3bench_test.go`), `SendFileIndexed`'s single-stream
compression is exactly what `SendFile` already does for every upload on these
backends, indexed or not: there is no regression to make up, and nothing here
needed a new parallel-part implementation to prove safe.

**The gap is real, but only on GCS**, which this plugin also supports
(`ATE_STORAGE_BACKEND` unset) but is not what lazy restore is benchmarked
against. Using the GKE throughput numbers already measured for this path
(`pkg/objectstorage/sparseparts.go`'s sizing comment: 1 stream ~87–107 MiB/s,
4 streams ~233–257, 8–12 streams ~518–622) against a 4 GiB, fully-resident
`pages.img` (`sparsePartCount` would plan 12 parts: `min(max(4096/64, 2), 12)`):

| path | streams | throughput | 4 GiB upload time |
|---|---|---|---|
| `SendFile` (non-indexed, today) | 12 (ranged) | ~520–620 MiB/s | ~6.6–7.9 s |
| `SendFileIndexed` (always single-stream) | 1 | ~87–107 MiB/s | ~38–47 s |

So enabling lazy-restore indexing against a GCS backend would add on the
order of **30–40 seconds** to the upload side of a worst-case (near-fully
resident) 4 GiB suspend — a real cost, but one that only matters if and when
this plugin is run against GCS with `--lazy-frame-size`/`index_files` in use.
Revisit a GCS-specific ranged-indexed path (per the paragraph above) if that
combination is ever benchmarked or deployed; it is out of scope here because
it would not be exercised by, or improve, this install's actual backends.

### Validation

```sh
go test -race ./pkg/objectstorage ./internal/objectstoreplugin ./cmd/objectstore-plugin -count=2
go test ./pkg/objectstorage -run '^$' -bench '^BenchmarkConcurrentSnapshotUploads$' -benchtime=1x -count=1
```

The tests cover ten overlapping snapshots with eight data files each, canceled
waiters, source and destination failures, retry after failure, manifest ordering,
large sparse sources, and slow uploads through the real S3 upload manager and GCS
writers. Their network peers are simulated; they do not require cloud credentials.

The benchmark compares admitting all 80 tiny-file uploads with sharing the
budget, using a destination that stalls for 20 ms. It samples peak heap growth
and reports files per second. It isolates compression backpressure; it is not a
measurement of cloud throughput or the sidecar's total resident memory.
