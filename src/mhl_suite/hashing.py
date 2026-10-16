"""
Hashing engine: the read-once multi-hash loop and the adaptive
parallel-hashing controller that both seal and verify drive. This is the leaf
of the suite - it imports nothing else from mhl_suite (the algorithm registry
lives in mhl_suite.algorithms, one layer up).

`get_hashes` (read-once multi-hash of one file), `hash_files`
(adaptive-parallel hashing of many files), `run_hash_jobs` (the controller
itself, for callers whose per-file work varies) and the `Hasher` protocol are
public API for external consumers as well as the rest of the suite.

Cross-module callers reach these functions through the module object (e.g.
`from mhl_suite import hashing; hashing.get_hashes`) so a test monkeypatching
`mhl_suite.hashing.get_hashes` / `_probe_read_bw_multi` / `_warmup_seq_bw` /
`calibrate_hash_bandwidth` still intercepts the call.
"""

import bisect
import math
import os
import queue
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from typing import TYPE_CHECKING, Generic, Protocol, TypeVar, runtime_checkable

if TYPE_CHECKING:
    import io

# Generic result type for the shared hashing controller (str digest lists for
# seal and hash_files, richer per-entry results for the verify engine).
_T = TypeVar("_T")


# -----------------------------------------------------------------------------
# Hasher protocol
# -----------------------------------------------------------------------------
# Both xxhash and hashlib hashers expose .update() and .hexdigest() but share no
# common ABC. We define a structural Protocol so the type checker understands
# what algorithm factories return without depending on private hashlib
# internals.
# Public: it is also the contract external consumers' factories must satisfy
# (hash_files accepts any constructor of an update/hexdigest object).


@runtime_checkable
class Hasher(Protocol):
    # Real hashers (xxhash, hashlib) accept any bytes-like buffer; we feed a
    # memoryview slice from readinto(), so the annotation must be wider than
    # bytes. Positional-only, because hashlib's C hashers take it that way.
    def update(self, data: "bytes | bytearray | memoryview", /) -> None: ...
    def hexdigest(self) -> str: ...


# -----------------------------------------------------------------------------
# Constants and lookups
# -----------------------------------------------------------------------------

# 1 MiB chunk size for streaming hashing is the (shallow) optimum: large enough
# to amortise read() syscall overhead, small enough to stay in CPU cache. Above
# ~4 MiB the bigger chunk only adds cache pressure. On a 1000 MB/s external SSD
# the choice barely moves the needle, seal is fully disk-bound (every supported
# hash runs faster than the disk delivers bytes), so the file read, not this
# loop, sets the pace.
HASH_CHUNK_SIZE = 1024 * 1024

# How many chunks the reader thread may hold in flight ahead of the hasher
# (see get_hashes). The ring only pays off when the hash is the slow side -
# md5/sha1 on storage near or above ~900 MB/s - and how deep it must be depends
# on the storage's stall pattern:
#   * an SSD never stalls: 4 chunks already recover the whole read/hash overlap
#     (+4-8% md5 on a ~1 GB/s SSD; nothing on a 3 GB/s one, where the stock
#     loop is CPU-bound already), 2026-09-26 / 2026-10-09;
#   * a RAID or an SMB share hiccups for a few ms at a time; a 4 MiB ring
#     drains in that gap and the hasher waits anyway. With 64 MiB queued the
#     ring rides through, and md5 reaches the read ceiling: +23-30% on a 12-bay
#     Areca over Thunderbolt, +35-49% on the same array over SMB, sequential;
#     and +13-17% per worker when hashing 4 files at once over SMB. 256 bought
#     nothing over 64 anywhere (2026-10-08/09).
# So 64 on the sequential path (one file, 64 MiB) and, in parallel, as deep as
# a shared budget allows: READ_AHEAD_BUDGET split across the pool's workers,
# clamped to [4, 64] - 4 or 8 workers still get 64 each, 16 get 32, never more
# than 512 MiB in flight. The policy lives in a thread-local so callers' jobs
# need not know which path the controller took: _Pool sets it on its worker
# threads, everything else (the main thread, the sequential warm-up thread) is
# deep.
READ_AHEAD_DEEP = 64
READ_AHEAD_SHALLOW = 4
READ_AHEAD_BUDGET = 512
_read_ahead = threading.local()


def _worker_read_ahead(workers: int) -> int:
    """Ring depth for each of `workers` concurrent hashers under the shared budget."""
    return max(READ_AHEAD_SHALLOW, min(READ_AHEAD_DEEP, READ_AHEAD_BUDGET // max(1, workers)))


def _current_read_ahead() -> int:
    return getattr(_read_ahead, "depth", READ_AHEAD_DEEP)


# ---------------------------------------------------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------------------------------------------------


def get_hashes(
    filepath: str,
    factories: "list[Callable[[], Hasher]]",
    on_progress: "Callable[[int], None] | None" = None,
    read_ahead: "int | None" = None,
) -> list[str]:
    """
    Compute several digests of `filepath` in a single read pass.

    `factories` is a list of hasher constructors (see the Hasher protocol;
    e.g. an Algorithm.factory). Every chunk read from disk is fed to all
    hashers, so an
    N-format seal costs one disk read instead of N - the read-once paradigm.
    Returns the hex digests as lowercase strings, aligned to `factories`.

    `on_progress`, if given, is called with the byte count of each chunk as it
    is read (every HASH_CHUNK_SIZE bytes), so a caller can drive a progress bar
    that advances *within* a large file rather than jumping once it finishes. It
    may be invoked from a worker thread when the adaptive controller hashes
    files concurrently, so the callback must be thread-safe.

    Reads run on a reader thread that keeps up to `read_ahead` chunks queued
    for the hashers (default: the per-thread policy, see READ_AHEAD_DEEP), so
    the disk and the hash overlap instead of alternating - hashlib and xxhash
    release the GIL inside update(), so the two threads really run in
    parallel. Buffers are allocated as the reader needs them, so a small file
    costs a small ring; a file of at most one chunk is read inline with no
    thread. A read error on the reader thread is re-raised here, and the file
    is closed only after the reader has stopped.

    We deliberately do NOT use hashlib.file_digest(): bench measurements showed
    it is 5-15% slower than this manual loop on typical media files; the wrapper
    overhead exceeds any internal optimisation it might apply. The manual loop
    is also forward-compatible with xxhash, which file_digest doesn't support
    anyway.
    """
    hashers: list[Hasher] = [factory() for factory in factories]
    depth = _current_read_ahead() if read_ahead is None else max(1, read_ahead)
    with open(filepath, "rb") as f:
        _hash_fileobj(f, hashers, on_progress, depth)
    return [hasher.hexdigest() for hasher in hashers]


def _hash_fileobj(
    f: "io.BufferedReader", hashers: "list[Hasher]", on_progress: "Callable[[int], None] | None", depth: int
) -> None:
    """
    The read path proper, on an open file: a file of at most one chunk is read
    inline, a bigger one through the reader ring.
    """
    if os.fstat(f.fileno()).st_size <= HASH_CHUNK_SIZE:
        _hash_inline(f, hashers, on_progress)
    else:
        _hash_through_reader(f, hashers, on_progress, depth)


def _hash_inline(f: "io.BufferedReader", hashers: "list[Hasher]", on_progress: "Callable[[int], None] | None") -> None:
    """One chunk at most: read it on this thread, no ring."""
    # readinto() reuses one buffer instead of allocating a fresh bytes object
    # per chunk (measured a few percent faster than read()).
    buf = bytearray(HASH_CHUNK_SIZE)
    n = f.readinto(buf)
    if n:
        chunk = memoryview(buf)[:n]
        for hasher in hashers:
            hasher.update(chunk)
        if on_progress is not None:
            on_progress(n)


def _hash_through_reader(
    f: "io.BufferedReader", hashers: "list[Hasher]", on_progress: "Callable[[int], None] | None", depth: int
) -> None:
    """
    Hash `f` from a ring of chunk buffers a reader thread keeps filled.

    `free` holds buffers the hashers are done with, `full` the ones the reader
    has filled (with their byte count). The reader allocates a new buffer only
    while the ring is below `depth` and `free` is empty, so it never outruns the
    hashers by more than `depth` chunks and a short file never allocates the
    full ring. Returns only after the reader thread has stopped, so the caller
    may close `f`.
    """
    free: queue.Queue = queue.Queue()
    full: queue.Queue = queue.Queue()

    def reader() -> None:
        allocated = 0
        try:
            while True:
                try:
                    buf = free.get_nowait()
                except queue.Empty:
                    if allocated < depth:
                        buf = bytearray(HASH_CHUNK_SIZE)
                        allocated += 1
                    else:
                        buf = free.get()
                if buf is None:  # the consumer bailed out
                    return
                n = f.readinto(buf)
                full.put((buf, n))
                if not n:
                    return
        except BaseException as e:  # noqa: BLE001 - whatever the read raised belongs to the consumer
            full.put((e, 0))

    t = threading.Thread(target=reader, name="get_hashes-reader", daemon=True)
    t.start()
    try:
        while True:
            buf, n = full.get()
            if isinstance(buf, BaseException):
                raise buf
            if not n:
                break
            chunk = memoryview(buf)[:n]
            for hasher in hashers:
                hasher.update(chunk)
            if on_progress is not None:
                on_progress(n)
            free.put(buf)
    finally:
        # Wake a reader blocked on an empty `free` and wait for it: the file
        # must not be closed under an in-flight readinto.
        free.put(None)
        t.join()


# -----------------------------------------------------------------------------
# Adaptive parallel hashing
# -----------------------------------------------------------------------------
# Hashing across files can run concurrently - xxhash and hashlib both RELEASE
# the GIL inside update(), so threads overlap reads and use several cores.
# Whether that helps depends entirely on the storage.
#
# The fact a naive "is the disk faster than the hash?" test misses: a single
# thread mostly cannot overlap I/O with hashing. get_hashes reads a chunk (disk
# busy, CPU idle) then hashes it (CPU busy, disk idle), and OS read-ahead only
# partially hides the alternation, so sequential throughput lands well below
# both the read and the hash rate - worst when the two are comparable. Parallel
#     workers overlap one thread's read with another's hash, so parallel
# throughput is bounded instead by the aggregate the storage sustains under
# concurrent reads and by the combined hash rate: par_bw(workers) =
# min(read_aggregate, workers * hash_bw) Parallelism is worth it when par_bw
# beats the sequential rate by a margin - UNLESS concurrent reads make the
# volume seek, which parallelism must never trigger. Measured on real media,
# that covers every volume type with one rule:
#
#   * Fast SSD (read ≫ hash): sequential loses ~30% to read/hash alternation and
#     the aggregate stays high, so parallelism helps (md5 ~2.7x on a ~3000 MB/s
#     SSD; ~1.2x on a USB SSD whose bus caps the aggregate).
#   * Slow SPINNING disk: concurrent reads make the head seek, so the AGGREGATE
#     collapses below single-stream → stay sequential. This is the only case
#     parallelism must avoid (a slow HDD regressed to 0.65x).
#   * Multi-stream NAS / RAID: single-stream can look slow next to the hash, yet
#     the volume sustains (or grows) bandwidth under concurrency and overlap
#     alone recovers the alternation loss → parallelise even when read_single <
#     hash (measured ~2x for md5 and ~1.5x for xxhash on an EditShare EFS).
#
# We measure three things, and none of the measured work is thrown away:
#   1. hash_bw        - pure in-RAM hash speed (no disk, ~50 ms).
#   2. seq_bw         - NOT modelled but measured on real work: hashing starts
#      sequentially (a warm-up worker runs the first job(s) exactly as a
#      sequential pass would) and the first seconds of per-chunk progress ARE
#      the sequential baseline - judged by the watch (see _RateWatch), so an
#      idle disk spinning up doesn't get baked in. Every warm-up byte is a
#      finished digest byte, and the measurement bakes in whatever read-ahead
#      overlap the volume really gives a single thread.
#   3. read_aggregate - a timed concurrent read across a few streams, taken once
#      the warm-up window has closed and while its last job is still hashing:
#      that job IS one of the streams (its bytes count, one stream fewer is
#      started, and a lane is held back to take its place should it end
#      mid-probe), so the volume sees exactly the parallel pool's N streams. The
#      others read through the production read path (get_hashes' reader ring, no
#      hasher), each walking its own lane of adjacent files from the MIDDLE of
#      the remaining job. The rate is the watch's estimate (see _RateWatch) -
#      the mean over the trailing half of the probe, past a fresh stream's ramp
#      - and it is wall-time-capped.
#
# The decision, in order:
#   * read_aggregate < 0.9 * seq_bw           → concurrent reads collapse below
#                                                even the sequential hashing
#                                                rate: seek-bound disk, stay
#                                                sequential. (Generous
#                                                threshold: genuine seek
#                                                collapse is drastic, probe
#                                                noise is not.)
#   * par_bw          < 1.10 * seq_bw          → parallelism can't clear the
#                                                measured baseline by enough to
#                                                matter (e.g. xxhash on a
#                                                bus-capped USB SSD) → stay
#                                                sequential.
#   * otherwise parallelise with enough workers to soak read_aggregate (at least
#     the probed stream count - on concurrency-tolerant storage idle-ish extra
#     workers cost ~nothing, undershooting costs the win).
#
# Because the warm-up job keeps running while the probe and then the pool start,
# a 100 GB first file still overlaps with the rest; and a job the warm-up gets
# through inside its window is never probed at all.
#
# The pool (_Pool) takes every remaining job up front, so `workers` files are in
# flight until the jobs run out - the warm-up runner's last job counted among
# them while it lasts, as in the probe. The pool's rate is read off the progress feed
# on a cadence (_AUTO_POLL_SECONDS) while the controller waits on the next
# in-order result, over at least _AUTO_RECHECK_BYTES of progress, so every
# figure is a true N-stream rate and a huge file at the head of the order can't
# hold the judgement back; one under the collapse line demotes to sequential at
# once. Stopping the pool - demotion, re-measure - cancels its queue and lets
# the files in flight finish.
#
# Conditions drift over a long run so every _AUTO_REMEASURE_SECONDS, at the next
# measurement (parallel) or job boundary (sequential) and while enough work
# remains to be worth it, the controller measures again and decides again with
# the same gates: running parallel, the next job alone on the warm-up thread
# gives a fresh seq_bw to hold the pool's own rate over the stretch against;
# running sequential, the start-up measurement runs again on the files ahead -
# warm-up on the next job, probe over the files after it. Nothing is thrown away
# either way, the pool is never re-sized, and the measurement repeats at most
# once per interval. A warm page cache can still fake the aggregate probe; the
# false-positive is harmless on real solid-state storage and self-corrects on a
# spinning disk.

# Below this total size, parallelism saves too little wall-time to bother probing.
_AUTO_MIN_BYTES = 2 * 1024 * 1024 * 1024
# Measurement windows, shared by the probe and the warm-up (see _RateWatch): a
# window closes once it spans at least this long AND this many bytes, two
# adjacent windows agreeing within the tolerance are a plateau, and this many in
# a row mean the rate has settled.
_AUTO_WINDOW_SECONDS = 0.15
_AUTO_WINDOW_BYTES = 32 * HASH_CHUNK_SIZE
_AUTO_STABLE_TOLERANCE = 0.10
_AUTO_SETTLED_WINDOWS = 3
# A feed that delivers in bursts can't be judged by short windows at all (e.g.
# an SMB client). A gap between deliveries longer than this many chunks' worth
# at the running mean rate is a stall; this many stalls mark the feed as bursty.
_AUTO_STALL_CHUNKS = 8
_AUTO_STALL_PERIODS = 2
_AUTO_BURSTY_STALLS = 4
# The aggregate probe stops as soon as a smooth feed has settled and otherwise
# at this cap, which a bursty feed always runs to. Every lane holds at least
# _AUTO_PROBE_LANE_BYTES so no stream runs dry before the measurement has
# settled.
_AUTO_PROBE_LANE_BYTES = 128 * 1024 * 1024
_AUTO_PROBE_MAX_SECONDS = 6.0
# Floors of the single-stream fallback probe: read at least this many bytes AND
# this long, the byte floor for a meaningful sample on a slow disk, the time
# floor to get a fast one past its ramp.
_AUTO_PROBE_MIN_BYTES = 128 * 1024 * 1024
_AUTO_PROBE_SECONDS = 1.0
# Concurrent streams the aggregate-bandwidth probe measures - the warm-up's
# still-running job among them - and the worker floor when parallelising.
_AUTO_PROBE_STREAMS = 4
# The sequential warm-up measures real hashing at least this long AND this deep,
# then closes as soon as its rate has settled, and by _AUTO_WARMUP_MAX_SECONDS
# regardless.
_AUTO_WARMUP_MIN_BYTES = 128 * 1024 * 1024
_AUTO_WARMUP_SECONDS = 2.0
_AUTO_WARMUP_MAX_SECONDS = 6.0
# The aggregate under concurrent reads sitting below the measured sequential
# rate by more than this means the volume is seek-bound (a spinning disk):
# genuine collapse is drastic (2-4x), so 0.9 keeps probe noise from ever reading
# as collapse while still firing long before parallelism could win. The same
# line demotes a running pool (see _AUTO_RECHECK_BYTES).
_AUTO_SEEK_COLLAPSE = 0.9
# Parallel throughput must beat the measured sequential rate by this factor
# before it's worth spinning up threads. Deliberately small: past the
# seek-collapse gate the volume tolerates concurrency, so a false positive costs
# ~nothing, while a bigger margin measurably forfeits real wins (md5 on a
# bus-capped USB SSD models ~1.14x and delivers ~1.2-1.3x - the probe's min()
# bound is conservative).
_AUTO_PARALLEL_MARGIN = 1.10
# The pool's rate is measured over stretches of at least this many bytes of
# progress and each is held against the sequential baseline, so a volume that
# goes cold mid-run (warm cache exhausted) is caught and demoted within one
# measurement. The floor is what makes every figure a many-file, N-stream rate:
# a run of sidecars between clips, or one file's slow stretch, can't close one
# alone.
_AUTO_RECHECK_BYTES = 8 * 1024 * 1024 * 1024
# How often, at most, the controller looks at the progress feed while results
# flow out of the pool, so a measurement closes at the first look past the
# floor rather than at the next in-order result - which, behind a huge file,
# could be many minutes away.
_AUTO_POLL_SECONDS = 0.25
# Every this many seconds of run time, at the next measurement (parallel) or
# job boundary (sequential), the controller measures again on the files ahead
# and decides again.
_AUTO_REMEASURE_SECONDS = 300.0
_AUTO_REMEASURE_MIN_REMAINING_SECONDS = 120.0
# Never spin up more than this many workers regardless of core count.
_AUTO_MAX_WORKERS = 16
# Wall-time budget for the in-RAM hash-speed calibration - long enough to
# average out jitter, short enough to vanish beside a multi-GB seal.
_AUTO_CALIBRATION_SECONDS = 0.05


class _Cancelled(BaseException):
    """
    Raised by a cancelled run's progress callback: the job unwinds at its next
    chunk. A BaseException so a job's per-file `except OSError` can't swallow
    it. Never reaches a caller - the run is cancelled only while unwinding on
    an exception of its own, by the controller or by a pool job that raised.
    """


class _Progress:
    """
    Thread-safe byte counter every job feeds per chunk (via its progress
    callback).

    The controller reads deltas off it to time the sequential warm-up and the
    pool's stretches - measurement rides on the real hashing work instead of
    separate throwaway reads.

    Also the run's stop signal: after cancel(), add() raises _Cancelled, so
    every in-flight job stops within one chunk without knowing about
    cancellation.
    """

    __slots__ = ("_cancelled", "_lock", "bytes")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancelled = False
        self.bytes = 0

    def add(self, n: int) -> None:
        if self._cancelled:
            raise _Cancelled
        with self._lock:
            self.bytes += n

    def cancel(self) -> None:
        """Make every further add() raise _Cancelled."""
        self._cancelled = True


# A job takes the controller's per-chunk progress callback (chained after the
# caller's own, see chain_progress) and returns its result: hashing one file
# (seal) or hashing-and-comparing one entry (verify). Public alias so callers
# building job lists for run_hash_jobs can type them.
HashJob = Callable[[Callable[[int], None]], _T]


def chain_progress(first: "Callable[[int], None] | None", second: "Callable[[int], None]") -> "Callable[[int], None]":
    """
    Compose a caller's optional per-chunk progress callback with the
    controller's byte counter.

    Jobs report each chunk to both consumers (progress bar and throughput
    measurement) through one callable; when the caller didn't ask for progress,
    the controller's counter is used directly.
    """
    if first is None:
        return second

    def both(n: int) -> None:
        first(n)
        second(n)

    return both


def _warmup_seq_bw(watch: "_RateWatch", nbytes: int, elapsed: float) -> float:
    """
    Sequential throughput (bytes/sec) measured over the warm-up window: the
    watch's estimate (the mean over the trailing half of the window, else
    plain nbytes/elapsed when the window was too short for one).

    Trivial on purpose: it is the seam tests mock to force a baseline, the way
    _probe_read_bw_multi is mocked to force an aggregate.
    """
    return watch.estimate(nbytes, elapsed)


class _Pool(Generic[_T]):
    """
    The parallel stretch's handle: every remaining job submitted up front to
    `workers` threads, results in input order.

    The executor's FIFO queue keeps `workers` files in flight until the jobs run
    out. `results()` hands over each job's result in input order as the earliest
    unfinished one completes (at most `workers` results wait behind a slow file)
    and is resumable. `close()` cancels the queue: nothing else starts, the
    files in flight finish and are yielded, and `taken` becomes the resume index.

    `beside` is the warm-up runner's future when its last job may still be
    hashing: that job is one of the `workers` streams the probe measured, so
    the pool holds one slot back until it ends and the volume sees `workers`
    streams throughout, never `workers` + 1.

    A job that raises cancels the run at once - every other job in flight, the
    pool's and the warm-up runner's, stops within a chunk and nothing queued
    starts - and `failure` keeps that exception for the controller, which may be
    woken by a _Cancelled from the runner's job before it reaches the raising
    future, and raises the failure in its place.
    """

    __slots__ = ("_ex", "_futs", "_yielded", "closed", "failure", "taken")

    def __init__(
        self, jobs: "list[HashJob[_T]]", workers: int, progress: _Progress, beside: "Future | None" = None
    ) -> None:
        self.closed = False
        self.failure: BaseException | None = None
        self._yielded = 0
        size = max(1, min(workers, len(jobs)))
        depth = _worker_read_ahead(size)
        self._ex = ThreadPoolExecutor(max_workers=size)
        slots = threading.Semaphore(size)
        if beside is not None and size > 1:
            slots.acquire()  # the runner's job holds a slot; called at once if it has already ended
            beside.add_done_callback(lambda _fut: slots.release())

        def run(job: "HashJob[_T]") -> _T:
            _read_ahead.depth = depth  # the pool's share of READ_AHEAD_BUDGET
            try:
                with slots:
                    return job(progress.add)
            except BaseException as e:
                if self.failure is None and not isinstance(e, _Cancelled):
                    self.failure = e
                progress.cancel()  # every job in flight stops at its next chunk
                self._ex.shutdown(wait=False, cancel_futures=True)  # nothing queued starts
                raise

        self._futs: list[Future[_T]] = []
        for job in jobs:
            try:
                self._futs.append(self._ex.submit(run, job))
            except RuntimeError:
                break  # a job has already failed and shut the queue: the run is unwinding
        self.taken = len(self._futs)

    def close(self) -> int:
        """Start nothing more and return the resume index."""
        self._ex.shutdown(wait=False, cancel_futures=True)
        self.closed = True
        # Workers take the queue in order, so the cancelled futures are a suffix.
        self.taken = next((i for i, fut in enumerate(self._futs) if fut.cancelled()), len(self._futs))
        return self.taken

    @property
    def pending(self) -> bool:
        """Jobs taken whose results are not handed over yet."""
        return self._yielded < self.taken

    def results(self, timeout: float | None = None) -> "Iterator[_T]":
        """
        Yield the results not handed over yet, in input order, waiting on the
        earliest unfinished job - for up to `timeout` seconds in all, if given,
        so the caller can look at the run between results.
        """
        deadline = None if timeout is None else time.perf_counter() + timeout
        while self.pending:
            try:
                result = self._futs[self._yielded].result(None if deadline is None else deadline - time.perf_counter())
            except TimeoutError:
                return
            self._yielded += 1
            yield result

    def join(self) -> None:
        """
        Release the threads; prompt once every result has been handed over.
        """
        self._ex.shutdown(wait=True)

    def abort(self) -> None:
        """Unwinding on an exception, the run already cancelled."""
        self._ex.shutdown(wait=True, cancel_futures=True)


def calibrate_hash_bandwidth(factories: "list[Callable[[], Hasher]]") -> float:
    """
    Combined in-RAM throughput (bytes/sec) of updating every hasher per chunk -
    no disk involved. Lets the controller tell whether a measured read rate is
    limited by the hash (CPU) or by the disk.

    With read-once multi-hashing each chunk is fed to all hashers, so the
    effective hash bandwidth is 1/Σ(1/bw_i) - slower than any single algorithm
    alone. Running the real multi-update loop captures that directly, so the
    storage probe in run_hash_jobs compares against the true per-byte cost
    rather than one algo's. ~50 ms is long enough to average out scheduler
    jitter and invisible beside a multi-GB seal.
    """
    buf = bytes(HASH_CHUNK_SIZE)
    hashers = [factory() for factory in factories]
    done = 0
    start = time.perf_counter()
    while time.perf_counter() - start < _AUTO_CALIBRATION_SECONDS:
        for hasher in hashers:
            hasher.update(buf)
        done += HASH_CHUNK_SIZE
    elapsed = time.perf_counter() - start
    return done / elapsed if elapsed > 0 else float("inf")


def _probe_read_bw(paths: list[str]) -> float:
    """
    Measure the volume's read bandwidth (bytes/sec) with a plain buffered read
    of the first files, stopping once we've read >=_AUTO_PROBE_MIN_BYTES AND
    spent >=_AUTO_PROBE_SECONDS - the byte floor gives a meaningful sample on a
    slow disk, the time floor makes a very fast one read enough to get past its
    ramp - or unconditionally at _AUTO_PROBE_MAX_SECONDS, so a 70 MB/s (or
    dying-USB 5 MB/s) volume spends 2 s probing, not half a minute.

    Not hashed - just read and timed. The bytes are re-read when the files are
    hashed for real, a negligible cost against a multi-GB seal.
    """
    buf = bytearray(HASH_CHUNK_SIZE)
    read = 0
    start = time.perf_counter()
    for p in paths:
        try:
            with open(p, "rb") as f:
                while n := f.readinto(buf):
                    read += n
                    elapsed = time.perf_counter() - start
                    if elapsed >= _AUTO_PROBE_MAX_SECONDS or (
                        read >= _AUTO_PROBE_MIN_BYTES and elapsed >= _AUTO_PROBE_SECONDS
                    ):
                        return read / elapsed
        except OSError:
            continue  # a file that won't open is the real hash pass's problem, not the probe's
    elapsed = time.perf_counter() - start
    return read / elapsed if elapsed > 0 else float("inf")


def _probe_lanes(
    paths: list[str], sizes: list[int], stream_count: int, *, front: bool = False
) -> "list[tuple[tuple[str, ...], int]]":
    """
    Choose `stream_count` lanes for the multi-stream probe over `paths` - the
    files the warm-up has not taken - each the files one stream reads in order
    (the first from the lane's byte offset).

    Lane k is every N-th file from the MIDDLE onwards, so the N streams always
    read N ADJACENT files at once - exactly the access pattern of the parallel
    pool, whose workers take consecutive jobs - and every stream owns about
    1/N of the job and never runs dry. Only files of at least
    _AUTO_PROBE_LANE_BYTES take part when the job has enough of them, so a card
    of clips with sidecars probes the clips; a job of small files probes them
    all, hundreds per lane.

    The middle, because the probe needs cache-cold regions and the job's own
    history says where they are: the warm-up has just read the files before
    these, and the tail is what a previous pass over the same files read last
    and left in RAM. A re-measure in a sequential run asks for the FRONT
    instead: nothing has read those files yet, and the pass reaches them right
    after the probe, so its bytes are served back from the page cache.

    A job of fewer files than streams slices the files it has at evenly spaced
    offsets instead: distinct regions are just as cold, and on a spinning disk
    two distant offsets seek exactly like two files, so the seek-collapse signal
    the probe exists to catch still fires.
    """
    n = len(paths)
    order = list(range(n)) if front else [*range(n // 2, n), *range(n // 2)]
    big = [i for i in order if sizes[i] >= _AUTO_PROBE_LANE_BYTES]
    pick = big if len(big) >= stream_count else order
    lanes = [(tuple(paths[i] for i in pick[k::stream_count]), 0) for k in range(min(stream_count, len(pick)))]
    if lanes and len(lanes) < stream_count:
        # Few files: the spare streams slice each lane's first file at evenly spaced offsets.
        size_of = dict(zip(paths, sizes, strict=True))
        base, extra = divmod(stream_count, len(lanes))
        sliced: list[tuple[tuple[str, ...], int]] = []
        for k, (files, _offset) in enumerate(lanes):
            per_file = base + (1 if k < extra else 0)
            sliced.extend((files[:1], size_of[files[0]] * j // per_file) for j in range(per_file))
        lanes = sliced
    return lanes


class _RateWatch:
    """
    Throughput estimator over a (now, total bytes) feed sampled every `period`
    seconds.

    `estimate` is the mean over the trailing half of the measurement: past the
    start-up transient and averaged over bursts.

    The rest of the watch decides when the caller may STOP measuring. Samples
    fold into windows that close once they span _AUTO_WINDOW_SECONDS AND
    _AUTO_WINDOW_BYTES; _AUTO_SETTLED_WINDOWS adjacent windows agreeing within
    _AUTO_STABLE_TOLERANCE and a smooth feed has `settled` - a ramp or a noisy
    feed never agrees. Delivery stalls (see _AUTO_STALL_CHUNKS) mark a `bursty`
    feed which never settles - and the caller's cap ends it.
    """

    __slots__ = (
        "_first_bytes",
        "_last_bytes",
        "_last_delivery",
        "_last_rate",
        "_period",
        "_run",
        "_samples",
        "_start",
        "_win_bytes",
        "_win_t",
        "stalls",
    )

    def __init__(self, period: float) -> None:
        self._period = period
        self._start: float | None = None
        self._first_bytes = 0
        self._samples: list[tuple[float, int]] = []
        self._last_bytes = 0
        self._last_delivery = 0.0
        self.stalls = 0
        self._win_t = 0.0
        self._win_bytes = 0
        self._last_rate = 0.0  # the last closed window's rate
        self._run = 0  # consecutive agreeing windows, the latest included

    def sample(self, now: float, nbytes: int) -> None:
        if self._start is None:
            self._start, self._first_bytes = now, nbytes
            self._last_bytes, self._last_delivery = nbytes, now
            self._win_t, self._win_bytes = now, nbytes
            self._samples.append((now, nbytes))
            return
        self._samples.append((now, nbytes))
        if nbytes > self._last_bytes and now > self._start:
            mean = (nbytes - self._first_bytes) / (now - self._start)
            if now - self._last_delivery > max(
                _AUTO_STALL_PERIODS * self._period, _AUTO_STALL_CHUNKS * HASH_CHUNK_SIZE / mean
            ):
                self.stalls += 1
            self._last_delivery = now
        self._last_bytes = nbytes
        secs, got = now - self._win_t, nbytes - self._win_bytes
        if secs < _AUTO_WINDOW_SECONDS or got < _AUTO_WINDOW_BYTES:
            return
        rate = got / secs
        last = self._last_rate
        self._run = self._run + 1 if last and abs(rate - last) <= _AUTO_STABLE_TOLERANCE * max(rate, last) else 1
        self._last_rate = rate
        self._win_t, self._win_bytes = now, nbytes

    @property
    def bursty(self) -> bool:
        return self.stalls >= _AUTO_BURSTY_STALLS

    @property
    def settled(self) -> bool:
        return not self.bursty and self._run >= _AUTO_SETTLED_WINDOWS

    def estimate(self, nbytes: int, elapsed: float) -> float:
        if self._start is not None:
            half = self._start + elapsed / 2
            i = bisect.bisect_left(self._samples, (half, -1))
            if i < len(self._samples) - 1:
                t_half, bytes_half = self._samples[i]
                t_end, bytes_end = self._samples[-1]
                if t_end > t_half and bytes_end > bytes_half:
                    return (bytes_end - bytes_half) / (t_end - t_half)
        return nbytes / elapsed if elapsed > 0 else float("inf")


def _probe_read_bw_multi(
    lanes: "list[tuple[tuple[str, ...], int]]",
    stream_count: int,
    companion: "tuple[_Progress, _Warmup] | None" = None,
) -> float:
    """
    Aggregate read bandwidth (bytes/sec) of `stream_count` concurrent streams,
    one per lane from _probe_lanes (files over a cache-cold region).

    Reveals whether the volume rewards concurrent reads (SSD / RAID /
    multi-stream NAS: aggregate >= single-stream) or is punished by them
    (seek-bound spinning disk: aggregate < single-stream). Each stream reads
    exactly as a parallel worker would - get_hashes' read path, reader thread
    and ring at the worker depth, just no hasher - so the probe measures the
    access pattern it is predicting. With a `companion` (the controller's
    progress counter and warm-up handle) the warm-up's still-running job is one
    of the streams: its bytes count and one lane is held back, started only if
    that job ends mid-probe, so the volume sees N streams throughout. The
    streams read until the watch (see _RateWatch) reports a settled smooth feed
    and otherwise stop at the _AUTO_PROBE_MAX_SECONDS deadline. The rate
    reported is the watch's estimate. Not hashed - the bytes stay in the page
    cache and are served back when the files are hashed for real.
    """
    n = min(stream_count, len(lanes))
    if n <= 1:
        return _probe_read_bw([path for files, _offset in lanes for path in files])
    own = _Progress()  # the streams' byte counter, and their stop signal
    depth = _worker_read_ahead(stream_count)

    def _one(lane: "tuple[tuple[str, ...], int]") -> None:
        files, offset = lane
        try:
            for path in files:
                try:
                    with open(path, "rb") as f:
                        if offset:
                            f.seek(offset)
                            offset = 0  # only the lane's first file starts part-way in
                        _hash_fileobj(f, [], own.add, depth)
                except OSError:
                    continue  # unreadable file is the real hash pass's problem; whatever it did read still counts
        except _Cancelled:
            return  # the probe has its measurement

    shared, running = companion if companion is not None else (None, None)
    mark = shared.bytes if shared is not None else 0
    held = 1 if running is not None and not running.done() else 0  # the lane kept for the job's place

    def total() -> int:
        return own.bytes + (shared.bytes - mark if shared is not None else 0)

    period = 0.01
    watch = _RateWatch(period)
    start = time.perf_counter()
    deadline = start + _AUTO_PROBE_MAX_SECONDS
    with ThreadPoolExecutor(max_workers=n) as ex:
        futs = [ex.submit(_one, lane) for lane in lanes[: n - held]]
        try:
            while not all(fut.done() for fut in futs):
                time.sleep(period)
                now = time.perf_counter()
                watch.sample(now, total())
                if now >= deadline or watch.settled:
                    break
                if held and running is not None and running.done():
                    held = 0
                    futs.append(ex.submit(_one, lanes[n - 1]))
        finally:
            own.cancel()  # settled, deadline, streams done or Ctrl+C: the join below is prompt either way
    # Leaving the with-block joins the streams; each exits within one chunk of
    # the stop signal, and those bytes are counted, so the fallback rate stays
    # honest.
    return watch.estimate(total(), time.perf_counter() - start)


class _Warmup:
    """
    The sequential warm-up's handle: the jobs it took (`taken`, in input order),
    their results as they complete, and the runner's future.

    One runner on the warm-up thread hashes job after job with no gap and stops
    before the next job once the window is closed, so `taken` is exact and the
    controller can start the probe and the parallel pool on the rest while the
    runner's last job is still hashing.
    """

    __slots__ = ("_cond", "_finished", "_fut", "_results", "_yielded", "closed", "taken")

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._results: list = []
        self._fut: Future | None = None
        self._finished = False
        self._yielded = 0
        self.closed = False
        self.taken = 0

    def run(self, jobs: "list[HashJob[_T]]", progress: _Progress, deadline: float) -> None:
        try:
            while True:
                with self._cond:
                    if self.closed or self.taken == len(jobs) or time.perf_counter() >= deadline:
                        return
                    i = self.taken
                    self.taken += 1
                result = jobs[i](progress.add)
                with self._cond:
                    self._results.append(result)
                    self._cond.notify_all()
        finally:
            # Flagged under the condition: the future turns done only after this
            # returns, and a raising job must not leave a drainer waiting.
            with self._cond:
                self._finished = True
                self._cond.notify_all()

    def close(self) -> int:
        """Stop the runner before its next job; return how many jobs it took."""
        with self._cond:
            self.closed = True
            return self.taken

    def done(self) -> bool:
        with self._cond:
            return self._finished

    def check(self) -> None:
        """Re-raise the runner's exception if it has stopped on one."""
        if self.done() and self._fut is not None:
            self._fut.result()

    @property
    def pending(self) -> bool:
        """Jobs taken whose results are not handed over yet."""
        return self._yielded < self.taken

    def results(self, timeout: float | None = None) -> "Iterator":
        """
        Yield the taken jobs' results not handed over yet, in order, waiting for
        the runner as needed - for up to `timeout` seconds in all, if given, so
        the caller can look at the run between results.
        """
        deadline = None if timeout is None else time.perf_counter() + timeout
        while self.pending:
            k = self._yielded
            with self._cond:
                wait = None if deadline is None else deadline - time.perf_counter()
                if not self._cond.wait_for(lambda k=k: len(self._results) > k or self._finished, wait):
                    return
                if len(self._results) <= k:
                    if self._fut is not None:
                        self._fut.result()  # the runner raised: re-raise it here
                    raise RuntimeError("warm-up runner stopped short of a job it took")
                result = self._results[k]
            self._yielded = k + 1
            yield result  # outside the lock: the consumer may take its time, the runner needs it


def _warmup(jobs: "list[HashJob[_T]]", warm_ex: ThreadPoolExecutor, progress: _Progress) -> "tuple[_Warmup, float]":
    """
    Run the sequential warm-up: real hashing, job after job on `warm_ex`'s
    single worker, until the measurement window closes - byte and time floors
    met and the rate settled (see _RateWatch), or the cap reached - or every
    job finished first.

    Returns (the warm-up handle, measured sequential bytes/sec). The runner's
    last job may still be running - the caller overlaps it with the probe and
    then the parallel pool rather than waiting, so a huge first file never
    serialises the rest.
    """
    warm = _Warmup()
    period = 0.02
    watch = _RateWatch(period)
    start = time.perf_counter()
    base = progress.bytes  # a re-measure starts mid-run: only this call's bytes count
    warm._fut = warm_ex.submit(warm.run, jobs, progress, start + _AUTO_WARMUP_MAX_SECONDS)
    while not warm.done():
        time.sleep(period)
        now = time.perf_counter()
        nbytes = progress.bytes - base
        watch.sample(now, nbytes)
        elapsed = now - start
        if elapsed >= _AUTO_WARMUP_MAX_SECONDS or (
            elapsed >= _AUTO_WARMUP_SECONDS and nbytes >= _AUTO_WARMUP_MIN_BYTES and watch.settled
        ):
            break
    warm.close()
    return warm, _warmup_seq_bw(watch, progress.bytes - base, time.perf_counter() - start)


def _decide(read_multi: float, seq_bw: float, hash_bw: float, cap: int, probe_n: int) -> "tuple[int, bool]":
    """
    The parallel-or-not call from the two measurements, as (workers, parallel).
    Sequential when concurrent reads collapse the aggregate below even the
    sequential hashing rate and when parallelism can't clear the baseline by a
    worthwhile margin. `workers` soaks the aggregate: at least the probed stream
    count, never more than the cores allow.
    """
    workers = min(cap, max(probe_n, math.ceil(min(read_multi, hash_bw * cap) / hash_bw)))
    par_bw = min(read_multi, workers * hash_bw)
    parallel = not (read_multi < _AUTO_SEEK_COLLAPSE * seq_bw or par_bw < _AUTO_PARALLEL_MARGIN * seq_bw)
    return workers, parallel


def _remeasure_due(measured_at: float, remaining: int, rate: float) -> bool:
    """Time for another look at the other mode - and enough work left for it to pay."""
    return (
        time.perf_counter() - measured_at >= _AUTO_REMEASURE_SECONDS
        and remaining >= _AUTO_REMEASURE_MIN_REMAINING_SECONDS * rate
    )


def _measure(
    paths: list[str],
    sizes: list[int],
    jobs: "list[HashJob[_T]]",
    pos: int,
    warm_ex: ThreadPoolExecutor,
    progress: _Progress,
    hash_bw: float,
    cap: int,
    probe_n: int,
    *,
    front: bool,
) -> "tuple[_Warmup, float, int, bool]":
    """
    Measure both modes on the files from `pos` on and decide - at start-up, and
    again at every sequential re-measure, so both sides are read off the files
    ahead rather than one off the files just done.

    First the sequential warm-up: real hashing, job after job on the warm-up
    thread, measured off the per-chunk progress feed - nothing here is
    throwaway, and the rate is the true sequential throughput. Then the
    aggregate read bandwidth across a few concurrent streams, which tells
    whether the volume rewards concurrency (SSD / RAID / NAS) or is punished by
    it: measured while the warm-up's last job is still hashing over the
    remaining files, from their middle at start-up and from the `front` at a
    re-measure. Then the gates (_decide).

    Returns (runner, seq_bw, workers, parallel). A runner that has already
    stopped on a raising job surfaces it here; a warm-up that got through every
    job leaves nothing to probe or to parallelise.
    """
    warm, seq_bw = _warmup(jobs[pos:], warm_ex, progress)
    warm.check()
    pos += warm.taken
    if pos == len(jobs):
        return warm, seq_bw, 1, False
    lanes = _probe_lanes(paths[pos:], sizes[pos:], probe_n, front=front)
    read_multi = _probe_read_bw_multi(lanes, probe_n, companion=(progress, warm))
    workers, parallel = _decide(read_multi, seq_bw, hash_bw, cap, probe_n)
    return warm, seq_bw, workers, parallel


def _unwind(pool: "_Pool | None", e: BaseException) -> BaseException:
    """
    Unwinding on `e` with the run cancelled: join the pool, if any, and pick the
    exception to raise.
    """
    if pool is None:
        return e
    pool.abort()
    if isinstance(e, _Cancelled) and pool.failure is not None:
        return pool.failure
    return e


def run_hash_jobs(
    paths: list[str], sizes: list[int], jobs: "list[HashJob[_T]]", calibrate: "Callable[[], float]"
) -> "Iterator[_T]":
    """
    The adaptive controller itself, public API: yield each job's result in input
    order, auto-tuning concurrency to the storage (see section comment).

    `paths[i]`/`sizes[i]` describe the file job `i` will read - they drive the
    aggregate probe and size the job - and `jobs[i]` does the hashing
    (typically via get_hashes), reporting per-chunk bytes to the progress
    callback it is handed (that feed is both the sequential warm-up
    measurement and the pool's re-checks). `calibrate` is a zero-arg callable
    returning the in-RAM hash bandwidth (bytes/sec) the job loop sustains -
    usually calibrate_hash_bandwidth(factories) - invoked lazily, only past the
    small-job early-returns. Jobs may run on worker threads; a job that raises
    tears down the run, so per-file failures a caller wants to survive must be
    caught inside the job and returned as part of its result. Shared by seal
    (which measures all its formats combined) and the verify engine (per-entry
    formats); hash_files is the simpler per-file-digests wrapper.
    """
    n = len(jobs)
    progress = _Progress()
    cap = min(_AUTO_MAX_WORKERS, os.cpu_count() or 4)
    # Not worth probing for a single file, a small job, or a uniprocessor.
    if n <= 1 or cap <= 1 or sum(sizes) < _AUTO_MIN_BYTES:
        for job in jobs:
            yield job(progress.add)
        return

    hash_bw = calibrate()
    probe_n = min(cap, _AUTO_PROBE_STREAMS)
    total = sum(sizes)

    # The warm-up goes first, on a volume nothing else has touched; its thread
    # lets the controller act the moment the window closes, and its last job
    # keeps running while the probe, then the parallel pool (if any), work on
    # the rest. cap >= 2 past the early-return, so the probe always measures.
    warm_ex = ThreadPoolExecutor(max_workers=1)
    pool: _Pool[_T] | None = None
    try:
        warm, seq_bw, workers, parallel = _measure(
            paths, sizes, jobs, 0, warm_ex, progress, hash_bw, cap, probe_n, front=False
        )
        pos = warm.taken
        measured_at = time.perf_counter()

        # From here the run alternates stretches in one mode or the other, each
        # ended by a re-measure, after which the decision is taken again. `warm`
        # is always the latest runner whose results go out.
        while pos < n:
            if parallel:
                pool = _Pool(jobs[pos:], workers, progress, beside=warm._fut)
                stretch_t = mark_t = time.perf_counter()
                stretch_b = mark_b = progress.bytes
                par_recent: float | None = None  # set when a re-measure is due
                # Results go out in input order - the runner's last job first,
                # it ran alongside the pool's first files - and the pool is
                # judged on a cadence while they are waited on, so a huge file
                # at the head of the order can't hold the measurement back.
                while warm.pending or pool.pending:
                    yield from (warm if warm.pending else pool).results(_AUTO_POLL_SECONDS)
                    got = progress.bytes - mark_b
                    if pool.closed or got < _AUTO_RECHECK_BYTES:
                        continue
                    now = time.perf_counter()
                    rate = got / (now - mark_t) if now > mark_t else float("inf")
                    mark_t, mark_b = now, mark_b + got
                    if rate < _AUTO_SEEK_COLLAPSE * seq_bw:
                        parallel = False
                        pool.close()
                    elif _remeasure_due(measured_at, total - progress.bytes, rate):
                        par_recent = (progress.bytes - stretch_b) / (now - stretch_t) if now > stretch_t else rate
                        pool.close()
                pool.join()
                pos += pool.taken  # every job the pool took has been handed over
                if par_recent is not None and pos < n:
                    warm, seq_bw = _warmup(jobs[pos:], warm_ex, progress)
                    pos += warm.taken
                    parallel = par_recent >= _AUTO_PARALLEL_MARGIN * seq_bw
                    measured_at = time.perf_counter()
            else:
                # Sequential: the runner's in-flight job IS the pass, so drain it
                # before carrying on here.
                yield from warm.results()
                stretch_t, stretch_b = time.perf_counter(), progress.bytes
                while pos < n:
                    yield jobs[pos](progress.add)
                    pos += 1
                    now = time.perf_counter()
                    rate = (progress.bytes - stretch_b) / (now - stretch_t) if now > stretch_t else float("inf")
                    if pos < n and _remeasure_due(measured_at, total - progress.bytes, rate):
                        # Measure again as at start-up, on the files ahead - the
                        # hash speed too, since CPU conditions move as well.
                        hash_bw = calibrate()
                        warm, seq_bw, workers, parallel = _measure(
                            paths, sizes, jobs, pos, warm_ex, progress, hash_bw, cap, probe_n, front=True
                        )
                        pos += warm.taken
                        measured_at = time.perf_counter()
                        break
        yield from warm.results()  # a re-measure's runner that took the last jobs
    except BaseException as e:
        # Ctrl+C, a job raising, or GeneratorExit from the consumer: stop every
        # in-flight job at its next chunk, start nothing more, join the threads.
        progress.cancel()
        warm_ex.shutdown(cancel_futures=True)
        failure = _unwind(pool, e)
        if failure is e:
            raise
        raise failure from None
    finally:
        # Never blocks: any in-flight runner job finishes on its own thread and
        # its result is drained above.
        warm_ex.shutdown(wait=False)


def hash_files(
    paths: "list[str]",
    sizes: "list[int]",
    factories: "list[Callable[[], Hasher]]",
    on_progress: "Callable[[int], None] | None" = None,
) -> "Iterator[list[str]]":
    """
    Public adaptive-parallel hashing API: yield, per path in input order, the
    file's digests - one per factory, aligned to `factories`, each file read
    once - auto-tuning concurrency to the storage (see section comment).

    This is the entry point for external consumers as well as any future
    in-suite caller that doesn't need seal's hashdates. `factories` are hasher
    constructors satisfying the Hasher protocol (update/hexdigest) - hashlib
    constructors, xxhash constructors, or any third-party hasher such as
    blake3.blake3 - so callers are NOT limited to the suite's algorithm
    registry. `sizes[i]` is the byte size of `paths[i]` (callers usually already
    have it from their own walk); the sizes drive the storage probe and size the
    job. `on_progress`, if given, receives per-chunk byte counts and may be
    called from worker threads, so it must be thread-safe.

    An OSError from an unreadable file propagates to whoever consumes the
    iterator; files after the failed one are not hashed. To hash the good files
    and collect the bad ones as errors instead of aborting, don't use this
    wrapper - build your own jobs for run_hash_jobs that catch OSError inside
    the job and return an error sentinel in place of digests (the verify engine
    does exactly this; seal deliberately does not, so an unreadable file aborts
    the whole seal rather than emitting a manifest that silently omits it).

    get_hashes is resolved at call time (module global) so test monkeypatches
    still intercept it; the combined hash bandwidth of all `factories` drives
    the parallelism decision.
    """
    jobs: list[HashJob[list[str]]] = [
        (lambda mon, p=p: get_hashes(p, factories, on_progress=chain_progress(on_progress, mon))) for p in paths
    ]
    return run_hash_jobs(paths, sizes, jobs, lambda: calibrate_hash_bandwidth(factories))
