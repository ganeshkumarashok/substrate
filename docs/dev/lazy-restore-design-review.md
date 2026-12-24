# Lazy restore: design review and alternatives

**Date:** 2026-12-23. **Scope:** the lazy-restore prototype on this branch (`cmd/ate-checkpointgofer`, `pkg/lazysnapshot`, the frame index in `pkg/objectstorage`, the plugin read sessions in `internal/objectstoreplugin`). **gVisor version:** `gvisor.dev/gvisor@v0.0.0-20261102110059-1cea747efe8d` (release-20261102.0).

**How this was produced.** Two AI reviewers worked independently from the source:

- an adversarial review of the checkpoint/restore path (Claude Sonnet);
- a comparison of alternative designs (Claude Opus).

Every claim below that cites gVisor was checked against the source at the pinned version. Latency figures for the alternatives are estimates, not measurements.

## The design under review

At resume time, atelet downloads every snapshot file except `pages.img`. It then opens a read session on the node's object-store plugin. ateworker writes the `gcs_opts.json` marker, which makes `runsc restore -background` fork `ate-checkpointgofer` as gVisor's checkpoint-gofer sidecar. The gofer serves `pages.img` by fetching 1 MiB zstd frames through the plugin socket. It verifies each frame against a SHA-256 frame index, whose digest is in the manifest, and then decodes it. Prototype on Azure (p50 wake, lazy vs. full download):

| Memory | Lazy | Full download |
|---|---|---|
| 4 GiB | 536 ms | 14,926 ms |
| 1 GiB | 266 ms | 4,156 ms |

## Verdict: the gofer is not the right long-term mechanism

The checkpoint-gofer hook is not what makes restore lazy. The sentry gets the same background, faulted-pages-first loading from any `pages.img` it can read at an offset:

- runsc opens the local `pages.img` and passes it as an FD (`runsc/sandbox/sandbox.go:780-802`).
- The sentry wraps that FD in `NewPagesFileFDReaderDefault` and feeds it to the same `AsyncMFLoader`, throttled for background restore (`runsc/boot/controller.go:432-437`, `:546`).

A Substrate gofer therefore buys only a page source. Its price is an exact gVisor-release pin, because it speaks the gVisor-internal `stateipc`/`urpc` protocol. Pipes and sockets can't replace it, because the reader uses positional reads. userfaultfd can't either, because the sentry fills memory with `preadv`, not faults.

**Recommendation:** serve `pages.img` from a **one-file FUSE helper in the worker pod**, and keep the gofer as the A/B baseline until the comparison in [Experiments](#experiments) is run. Upstream a socket-backed page source to gVisor only if FUSE is measurably worse. A file-backed source is also the only option here that Cloud Hypervisor microVMs can share (see [Making it runtime-generic](#making-it-runtime-generic-gvisor-and-cloud-hypervisor)).

## Findings on checkpoint/restore

| # | Severity | Finding | Evidence |
|---|---|---|---|
| 1 | P0, applies to every page source | **No "block and retry" inside gVisor.** Any failed or short page read sets a sticky EIO. `postRestore` then SIGKILLs the whole sandbox, even though the app is already running and even if the failed read was background-loading memory the app never touched. Retries can only happen in the page source. Today each fetch gets 4 attempts with 50 ms–2 s backoff, so a store outage of more than a few seconds kills an actor that had resumed successfully. Today's full-download path would only delay the start. | gVisor `pkg/sentry/pgalloc/save_restore.go:2051-2055` (and `:1614`); `runsc/boot/restore.go:734-739`. Ours: `pkg/lazysnapshot/client.go:61`, `cmd/ate-checkpointgofer/remote.go:388` |
| 2 | P1 | **A checkpoint taken while pages are still loading waits for the full load.** `MemoryFile.SaveTo` calls `AwaitLoadAll` first. This is good for integrity, because a new snapshot never depends on the old one, but a drain right after a lazy wake pays the rest of the load (about 12 s at 4 GiB). Check the drain and checkpoint deadlines against this. | `pkg/sentry/pgalloc/save_restore.go:190` |
| 3 | P1 | **The gofer has no OS-level isolation.** runsc forks it with only `Setsid` (plus an optional cgroup): no seccomp, no namespaces, no capability drop. It runs as root in the worker pod, holds the read capability, and decodes zstd. "No new privilege" is true but not "isolated". | `runsc/sandbox/sandbox.go:2587-2670` |
| 4 | P2 | **Our release check is stricter than gVisor's.** `checkSkippedRelease` refuses to start on a `SKIP:` or `TESTONLY_SKIP:` label that doesn't match. gVisor treats those as warn-only, the supported escape hatch for canaries, so a mixed-version rollout has no override. | `cmd/ate-checkpointgofer/release.go:87-94` vs. gVisor `runsc/gvisorbinaries/gvisorbinaries.go` |

Checked and found sound: the frame and extent mapping in `pkg/lazysnapshot/reader.go` (`overlappingExtents`, `frameIndexAt`, `neededFrames`). Also, `ATE_LAZY_RESTORE`, which carries the capability, is passed only to the sandbox's own `runsc restore`, never to app-container restores (`cmd/ateworker-gvisor/runsc.go:245-273`).

## Alternatives compared

| | Checkpoint gofer (current) | **One-file FUSE in worker pod** | Block device (ublk/NBD) | Upstream socket-backed source in gVisor | Presigned URLs, plugin off the data path |
|---|---|---|---|---|---|
| gVisor change | None (uses hook) | **None** | None | New backend | None |
| Version pin | Exact release | **None** (stable "pread a file" interface) | None | None once merged | Same as consumer |
| Privilege | Root in pod, no cap drop | Helper can drop caps after mount; pods already keep `CAP_SYS_ADMIN` (`internal/nodepath/nodepath.go:79`) | Root host daemon creating devices | Same as gofer | Pod needs egress to the store |
| 4 GiB wake | 536 ms (measured) | about 540–560 ms (est.) | about the same as FUSE | about the same as gofer | about the same |
| Store stalls | Gofer can retry; can't be restarted (child of runsc) | **Supervised by ateworker**; can block, retry and be restarted (restart unverified) | NBD timeout → EIO | Same as gofer | Removes plugin-restart P0 |
| Effort | Done | About 1–2 weeks (adapter around the existing `lazysnapshot.ReaderAt`) | 4–6 weeks; rejected on privilege | Weeks of code + months of review | About 1 week; v2 option |

Rejected without a full row:

- **erofs + fscache on-demand:** `CACHEFILES_ONDEMAND` is unset on the bench kernel, and the host kernel would parse bucket data.
- **The sentry fetching remotely itself:** puts network access and the capability inside the sandbox.
- **Reordering `pages.img` so hot pages come first:** needs a gVisor change. A recorded working-set prefetch works with any source.

### What FUSE needs to get right

- **Mount the whole image directory, not just `pages.img`.** runsc clones the restore directory with `OPEN_TREE_CLONE` and without `AT_RECURSIVE` (`runsc/sandbox/sandbox.go:720`), so a mount on the file alone is invisible to it. Watch for the "not protected from modification" warning (`sandbox.go:744`), which means the clone fell back.
- **Set `FOPEN_DIRECT_IO`.** Without it, a second page-cache copy of up to 4 GiB is charged to the sandbox memcg. runsc also tries `O_DIRECT` on the pages file first (`sandbox.go:768-777`).
- **Read ahead in the helper.** The sentry keeps only 4–12 reads of 4 MiB in flight (`pkg/sentry/state/stateio/pagesfile.go:21-23,49`), against the gofer's 16.
- **Keep a stuck helper from hanging the sandbox.** FUSE has no default timeout, so the stall test below must show the sandbox can still be killed.

### Two constraints worth restating

- **"No node daemon parses bucket data" already doesn't hold:** the plugin decompresses zstd on every full fetch. The line worth defending is narrower: no host-kernel parsing and no root device creation.
- **A per-restore capability works much like a read-only presigned URL scoped to the actor's own snapshot.** That would make presigned URLs acceptable later. The costs are an irrevocable bearer token and no byte budget.

## Making it runtime-generic (gVisor and Cloud Hypervisor)

Lazy restore should not be gVisor-only. Today it is, twice over:

- atelet's eligibility check requires the gVisor runtime class (`cmd/atelet/lazyrestore.go:132`).
- The checkpoint-gofer hook exists only in runsc, so the gofer can never serve a microVM.

A file-backed page source removes the second limit. Both runtimes already read guest memory from a local file:

| | gVisor | Cloud Hypervisor (`ateworker-microvm`) |
|---|---|---|
| Memory file | `pages.img` (+ `pages_meta.img`, `checkpoint.img`) | `memory-ranges` (+ `config.json`, `state.json`) |
| Lazy mechanism | Sentry `AsyncMFLoader`: faulted pages first, background load of the rest | `vm.restore` with `OnDemand`: a userfaultfd handler; from v53 it also background-prefaults every page (CH PR #8150) |
| Checkpoint mid-load | Waits for `AwaitLoadAll` | Refuses `vm.snapshot` until prefault finishes (CH PR #8556, issue #8525) |
| What Substrate uses today | Background restore | **Eager (`Copy`) on CH ≥ 53**: the prefault storm starved the guest (`cmd/ateworker-microvm/internal/ch/prefault.go:32-42`, `restore.go:47-69`) |

The two runtimes converge on the same model: demand faults, a background fill, and a checkpoint that waits for the full load. The serving layer can therefore be shared.

**Generic (shared by both runtimes):**
- the frame index at upload (`SendFileIndexed` already handles sparse files);
- plugin read sessions and capabilities;
- `lazysnapshot.ReaderAt`;
- the FUSE helper that exposes "remote object as a local read-only file";
- retry and supervision policy;
- the background pull to local disk;
- fallback telemetry.

**Per runtime (a small adapter):**
- which file is remote;
- eligibility;
- how the runtime is pointed at the mounted directory;
- the restore mode.

Cloud Hypervisor-specific points to settle before extending it there:

1. **On CH ≥ 53, Substrate restores eagerly, so lazy restore would only change where the eager read comes from.** Wake latency wouldn't improve until OnDemand is usable again. The prefault storm may behave differently when it is rate-limited by the store instead of local disk; that needs testing, not assuming.
2. **On CH < 53, OnDemand pages from the source file for the VM's whole life** (`restore.go:405-412`), with no background fill. A remote-backed file would keep the actor dependent on the store indefinitely. The helper's background pull to local disk becomes required, not a P2.
3. **A checkpoint of an OnDemand-restored VM merges the sparse delta onto the full base** (`checkpoint.go:310-330`, `mergeOnDemandDelta`), which reads the whole base. With a remote base, that is a full download at suspend time, unless the pull has finished. Uploading only the delta would avoid it, which reopens the tabled delta-snapshot work.
4. **Unverified:** whether CH's userfaultfd handler reads `memory-ranges` with `pread` (fine with FUSE and `FOPEN_DIRECT_IO`) or through a shared `mmap` (which needs the page cache, or `FUSE_DIRECT_IO_ALLOW_MMAP` on Linux 6.6+).

## Experiments

One round each, at 4 GiB unless noted:

1. **FUSE against the gofer.** Measure wake time, wake plus touching 5%, full-load time and the sandbox's peak memory. FUSE passes if it's within +50 ms and 10% of the gofer.
2. **Same run on a 2-vCPU actor**, with and without helper read-ahead, to see whether the sentry's 4 reads in flight cap throughput.
3. **Stall and kill, on both.** Pause the store for 30 s at about 50% loaded, then kill the page source. Check:
   - whether the actor survives the stall;
   - that a killed page source gives a clean EIO, not processes stuck in D state;
   - that `runsc kill` finishes in under 5 s.
4. **Checkpoint mid-load:** confirm the drain or checkpoint deadline covers `AwaitLoadAll` at 4 GiB.
5. **Mass wake:** 32 actors on one node through the plugin, against presigned URLs.
6. **Cloud Hypervisor:**
   - Check how the userfaultfd handler reads `memory-ranges` (`pread` or `mmap`).
   - Run one OnDemand restore on CH ≥ 53 from a FUSE-backed, store-rate-limited file, and see whether the guest still starves.

## Changes to the open-issues list

- **Re-scope "decide what happens when the store fails mid-load".** gVisor allows only one outcome: the sandbox is killed. The real decisions are the page source's retry budget and how fast the control plane re-resumes the actor after the kill.
- **Generalise "a plugin restart kills loading actors".** It is one instance of finding 1.
- **Replace "a gofer per gVisor release" with the FUSE comparison.**
