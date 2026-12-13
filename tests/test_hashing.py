"""
Tests for the adaptive hashing controller (mhl_suite.hashing).

These pin the *decisions* (sequential vs parallel-N vs demotion), the output
invariant of run_hash_jobs / _probe_read_bw / _Pool and the interruption
contract, never the throughput numbers (which are hardware-bound). The
controller is driven here through classic_seal's _hash_files wrapper (the
digests+hashdate job shape seal uses); the verify engine's integration is
covered in the verify tests.
"""

import hashlib
import itertools
import os
import threading
import time
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from mhl_suite import hashing as core_hashing
from mhl_suite.algorithms import ALGORITHMS
from mhl_suite.record import compute_entries
from tests.helpers import get_hash

if TYPE_CHECKING:
    from collections.abc import Callable


def seal_hash_files(paths, sizes, algorithms):
    """
    The seal engines' shared hash step, read as (digests, hashdate) per file.
    """
    for entries in compute_entries(paths, sizes, [algorithms] * len(paths)):
        yield [e.digest for e in entries], entries[0].hashdate


class TestAdaptiveHashing:
    """
    Behaviour of run_hash_jobs / _probe_read_bw / _Pool, driven through the
    seal engines' job shape (record.compute_entries).

    The disk/hash measurements are mocked so the tests are deterministic on any
    machine - including the all-important guarantee that concurrency never
    changes the manifest.
    """

    @staticmethod
    def _make_files(tmp_path, count, algo="md5"):
        paths, sizes = [], []
        for i in range(count):
            p = tmp_path / f"f{i:04d}.bin"
            p.write_bytes(bytes([i % 256]) * (1000 + i))  # distinct content & size
            paths.append(str(p))
            sizes.append(p.stat().st_size)
        ref = [get_hash(p, algo) for p in paths]  # pure-sequential reference
        return paths, sizes, ref

    def _force(self, monkeypatch, *, seq_bw, hash_bw, read_bw_multi, cpu=8, min_bytes=0, recheck=8 * 1024**3):
        # seq_bw is the measured sequential baseline (normally taken off the
        # warm-up's real progress; mocked through the _warmup_seq_bw seam) and
        # read_bw_multi the aggregate the volume sustains under concurrent
        # reads. Zeroing the warm-up cap closes the window before the runner
        # takes a job, so every file exercises the decided path. `recheck` is
        # the pool's measurement floor: the stock 8 GiB means a run over a few
        # KB of files is never judged, 1 means it is judged at every result.
        monkeypatch.setattr(core_hashing, "_AUTO_MIN_BYTES", min_bytes)
        monkeypatch.setattr(core_hashing, "_AUTO_RECHECK_BYTES", recheck)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.0)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MIN_BYTES", 0)  # a warm-up over a few KB may settle
        monkeypatch.setattr(core_hashing, "calibrate_hash_bandwidth", lambda factories: hash_bw)
        monkeypatch.setattr(core_hashing, "_warmup_seq_bw", lambda *_: seq_bw)
        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", lambda lanes, n, **kw: read_bw_multi)
        monkeypatch.setattr(core_hashing.os, "cpu_count", lambda: cpu)

    def _spy_pool(self, monkeypatch, *, on_close=None, before_results=None):
        """
        Record the worker count of every pool the controller starts (one per
        parallel stretch); `on_close` runs right after a pool's queue has been
        cancelled - the hook the gated jobs below are released from - and
        `before_results` each time the controller turns to a pool's results,
        which is what it does before it judges the pool.
        """
        calls: list[int] = []
        real = core_hashing._Pool

        class Spy(real):
            def __init__(self, jobs, workers, progress, beside=None):
                calls.append(workers)
                super().__init__(jobs, workers, progress, beside)

            def results(self, timeout=None):
                if before_results is not None:
                    before_results()
                return super().results(timeout)

            def close(self):
                taken = super().close()
                if on_close is not None:
                    on_close()
                return taken

        monkeypatch.setattr(core_hashing, "_Pool", Spy)
        return calls

    # --- output invariance: the manifest must be identical on every path -----

    def test_output_identical_parallel_branch(self, tmp_path, monkeypatch):
        paths, sizes, ref = self._make_files(tmp_path, 30)
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=4000)
        assert [d for d, _hashdate in seal_hash_files(paths, sizes, ["md5"])] == [[r] for r in ref]

    def test_output_identical_demotion_branch(self, tmp_path, monkeypatch):
        paths, sizes, ref = self._make_files(tmp_path, 30)
        # seq_bw huge => every window's measured rate < seq_bw => demote; a tiny recheck window makes demotion leave a
        # real sequential remainder.
        self._force(monkeypatch, seq_bw=1e18, hash_bw=1e18, read_bw_multi=1e30, recheck=1)
        assert [d for d, _hashdate in seal_hash_files(paths, sizes, ["md5"])] == [[r] for r in ref]

    def test_output_identical_sequential_gate(self, tmp_path, monkeypatch):
        paths, sizes, ref = self._make_files(tmp_path, 30)
        # disk-bound and concurrency doesn't scale: parallel can't clear the margin
        self._force(monkeypatch, seq_bw=95, hash_bw=1000, read_bw_multi=100)
        assert [d for d, _hashdate in seal_hash_files(paths, sizes, ["md5"])] == [[r] for r in ref]

    # --- decisions -----------------------------------------------------------

    def test_seek_bound_disk_never_parallelises(self, tmp_path, monkeypatch):
        """
        A seek-bound spinning disk (aggregate COLLAPSES under concurrent reads:
        read_multi < seq_bw) must stay sequential - the branch that protects the
        head from seek-thrash.
        """
        paths, sizes, _ = self._make_files(tmp_path, 10)
        self._force(monkeypatch, seq_bw=110, hash_bw=1000, read_bw_multi=60)
        calls = self._spy_pool(monkeypatch)
        list(seal_hash_files(paths, sizes, ["md5"]))
        assert calls == [], f"seek-bound must not start a pool, saw {calls}"

    def test_two_large_files_on_seek_bound_disk_stay_sequential(self, tmp_path, monkeypatch):
        """
        The few-huge-files case (n=2, common with OCF) must still consult the
        multi-stream probe - via offset slices - and stay sequential when it
        collapses. There's no demotion rescue here (both files would be in
        flight at once), so the up-front decision has to be right.
        """
        paths, sizes, _ = self._make_files(tmp_path, 2)
        self._force(monkeypatch, seq_bw=140, hash_bw=1000, read_bw_multi=60)
        calls = self._spy_pool(monkeypatch)
        list(seal_hash_files(paths, sizes, ["md5"]))
        assert calls == [], f"2-file seek-bound job must not start a pool, saw {calls}"

    def test_hash_far_outruns_disk_stays_sequential(self, tmp_path, monkeypatch):
        """
        When the sequential baseline already sits at the aggregate ceiling (e.g.
        xxhash on a bus-capped volume: seq 99 ~ aggregate 100), parallelism
        can't clear the margin - stay sequential.
        """
        paths, sizes, _ = self._make_files(tmp_path, 10)
        self._force(monkeypatch, seq_bw=99, hash_bw=13_000, read_bw_multi=100)
        calls = self._spy_pool(monkeypatch)
        list(seal_hash_files(paths, sizes, ["md5"]))
        assert calls == [], f"hash-dominated volume must stay sequential, saw {calls}"

    def test_nas_scaling_parallelises(self, tmp_path, monkeypatch):
        """
        The NAS case: measured sequential hashing (535) sits far below the
        concurrent-read aggregate (1500), so the controller must parallelise
        with the probed stream floor even though hash (846) outruns sequential.
        """
        paths, sizes, _ = self._make_files(tmp_path, 10)
        self._force(monkeypatch, seq_bw=535, hash_bw=846, read_bw_multi=1500, cpu=8)
        calls = self._spy_pool(monkeypatch)
        list(seal_hash_files(paths, sizes, ["md5"]))
        assert calls == [4], f"expected one pool of 4 workers (probed stream floor), saw {calls}"

    def test_overlap_parallelises_without_read_scaling(self, tmp_path, monkeypatch):
        """
        Even when concurrency does NOT raise aggregate bandwidth beyond one
        stream's rate (read_multi 950 vs a sequential baseline of 535), overlap
        alone recovers the read/hash alternation loss - parallelise, and use the
        probed stream count so the measured aggregate is actually realised.
        """
        paths, sizes, _ = self._make_files(tmp_path, 10)
        self._force(monkeypatch, seq_bw=535, hash_bw=950, read_bw_multi=950, cpu=8)
        calls = self._spy_pool(monkeypatch)
        list(seal_hash_files(paths, sizes, ["md5"]))
        assert calls == [4], f"expected one pool of 4 workers (probed stream floor), saw {calls}"

    def test_parallel_worker_count_from_bandwidth(self, tmp_path, monkeypatch):
        """
        workers ~ ceil(read_bw_multi / hash_bw) once that exceeds the probed
        stream floor.
        """
        paths, sizes, _ = self._make_files(tmp_path, 10)
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=6000, cpu=8)
        calls = self._spy_pool(monkeypatch)
        list(seal_hash_files(paths, sizes, ["md5"]))
        assert calls == [6], f"expected one pool of 6 workers, saw {calls}"

    def test_worker_count_clamped_to_cores(self, tmp_path, monkeypatch):
        paths, sizes, _ = self._make_files(tmp_path, 10)
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=100_000, cpu=4)  # wants 100, capped to cores
        calls = self._spy_pool(monkeypatch)
        list(seal_hash_files(paths, sizes, ["md5"]))
        assert calls == [4]

    def test_small_job_skips_probe(self, tmp_path, monkeypatch):
        paths, sizes, ref = self._make_files(tmp_path, 5)
        monkeypatch.setattr(core_hashing, "_AUTO_MIN_BYTES", 10 * 1024**3)  # larger than the job
        probed: list[int] = []
        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", lambda lanes, n, **kw: probed.append(1) or 1.0)
        assert [d for d, _hashdate in seal_hash_files(paths, sizes, ["md5"])] == [[r] for r in ref]
        assert probed == [], "a sub-threshold job must not probe the disk"

    def test_single_file_skips_probe(self, tmp_path, monkeypatch):
        paths, sizes, ref = self._make_files(tmp_path, 1)
        monkeypatch.setattr(core_hashing, "_AUTO_MIN_BYTES", 0)
        probed: list[int] = []
        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", lambda lanes, n, **kw: probed.append(1) or 9e9)
        assert [d for d, _hashdate in seal_hash_files(paths, sizes, ["md5"])] == [[r] for r in ref]
        assert probed == [], "nothing to parallelise across a single file"

    # --- the pool --------------------------------------------------------------

    def test_pool_preserves_order(self, tmp_path):
        # Several workers or one, results come back in input order, every
        # chunk reported to the counter.
        paths, sizes, ref = self._make_files(tmp_path, 20)

        def jobs() -> "list[Callable[[Callable[[int], None]], str]]":
            return [(lambda mon, p=p: get_hash(p, "md5", on_progress=mon)) for p in paths]

        sink = core_hashing._Progress()
        for workers in (4, 1):
            pool = core_hashing._Pool(jobs(), workers, sink)
            assert list(pool.results()) == ref
            pool.join()
        assert sink.bytes == 2 * sum(sizes)  # every chunk reported, both passes

    def test_pool_runs_jobs_concurrently_in_order(self, tmp_path):
        """
        The pool runs each job callable - whatever it is, hashing or not - and
        hands back results in input order; results() is resumable.
        """
        paths, _, _ = self._make_files(tmp_path, 6)
        jobs: list[Callable[[Callable[[int], None]], str]] = [(lambda mon, p=p: f"STUB:{p}") for p in paths]
        pool = core_hashing._Pool(jobs, 3, core_hashing._Progress())
        assert next(pool.results()) == f"STUB:{paths[0]}"
        assert list(pool.results()) == [f"STUB:{p}" for p in paths[1:]]
        pool.join()

    def test_pool_close_cancels_the_queue_and_reports_the_resume_index(self):
        """
        Every job is submitted up front; close() lets the files in flight
        finish, starts nothing more, and `taken` is the first job that never
        started - where the controller resumes in the other mode.
        """
        gate = threading.Event()
        started: list[int] = []

        def make(i):
            def job(mon):
                started.append(i)
                gate.wait(5)
                mon(1)
                return i

            return job

        pool = core_hashing._Pool([make(i) for i in range(6)], 2, core_hashing._Progress())
        while len(started) < 2:
            time.sleep(0.001)
        assert pool.close() == 2
        assert pool.taken == 2
        assert pool.closed
        gate.set()
        assert list(pool.results()) == [0, 1]
        pool.join()
        assert sorted(started) == [0, 1], "queued jobs never started"

    def test_pool_job_failure_cancels_the_run_at_once(self):
        """
        A job that raises stops every other job within a chunk - the run's
        progress counter is cancelled from the pool thread - and keeps its
        exception in `failure` for the controller: what results() raises first
        is whatever is earliest in input order, here job 0's _Cancelled, and the
        controller raises the failure in its place.
        """
        progress = core_hashing._Progress()
        outcomes: dict[int, str] = {}
        under_way = threading.Barrier(3)  # the failure comes with all three in flight

        def make(i):
            def job(mon):
                under_way.wait(5)
                if i == 1:
                    outcomes[i] = "raised"
                    raise OSError("disk gone")
                try:
                    for _ in range(500):
                        mon(1)
                        time.sleep(0.01)
                except core_hashing._Cancelled:
                    outcomes[i] = "cancelled"
                    raise
                outcomes[i] = "done"
                return i

            return job

        pool = core_hashing._Pool([make(i) for i in range(3)], 3, progress)
        start = time.perf_counter()
        with pytest.raises(core_hashing._Cancelled):
            list(pool.results())
        pool.abort()
        assert time.perf_counter() - start < 2.0, "no job hashed its 5 s file to the end"
        assert isinstance(pool.failure, OSError)
        assert outcomes == {0: "cancelled", 1: "raised", 2: "cancelled"}

    def test_probe_read_bw_skips_unreadable(self, tmp_path, monkeypatch):
        good = tmp_path / "g.bin"
        good.write_bytes(b"x" * 4096)
        monkeypatch.setattr(core_hashing, "_AUTO_PROBE_MIN_BYTES", 1)
        monkeypatch.setattr(core_hashing, "_AUTO_PROBE_SECONDS", 0.0)
        bw = core_hashing._probe_read_bw([str(tmp_path / "missing.bin"), str(good)])
        assert bw > 0  # unreadable path skipped without error, good file measured

    def test_carries_well_formed_per_file_hashdate(self, tmp_path):
        """
        Each file comes back paired with an ISO-8601 hashdate captured by the
        hashing worker (precise even in parallel windows), not stamped at emit.
        """
        paths, sizes, ref = self._make_files(tmp_path, 3)
        out = list(seal_hash_files(paths, sizes, ["md5"]))
        assert [d for d, _ in out] == [[r] for r in ref]
        for _digests, hashdate in out:
            assert datetime.fromisoformat(hashdate).tzinfo is not None

    def test_probe_read_bw_multi_reads_lanes_concurrently(self, tmp_path):
        """
        The multi-stream probe reads one lane per stream - a run of files, the
        first from the lane's offset - concurrently, and returns a positive
        aggregate rate; a lane of several small files is walked to its end.
        """
        lanes = []
        for i in range(4):
            files = []
            for j in range(3):
                p = tmp_path / f"m{i}_{j}.bin"
                p.write_bytes(bytes([i]) * (1024 * 1024))
                files.append(str(p))
            lanes.append((tuple(files), 0))
        assert core_hashing._probe_read_bw_multi(lanes, 4) > 0
        big = tmp_path / "big.bin"
        big.write_bytes(b"x" * (4 * 1024 * 1024))
        assert core_hashing._probe_read_bw_multi([((str(big),), 0), ((str(big),), 2 * 1024 * 1024)], 2) > 0

    def test_probe_read_bw_multi_single_falls_back(self, tmp_path):
        """
        With fewer than two streams there is nothing to overlap, so it defers to
        the single-stream probe.
        """
        p = tmp_path / "one.bin"
        p.write_bytes(b"x" * 4096)
        assert core_hashing._probe_read_bw_multi([((str(p),), 0)], 1) > 0

    def test_probe_read_bw_multi_tolerates_unreadable(self, tmp_path):
        """
        An unreadable file contributes zero bytes instead of raising - the
        stream moves on to the lane's next file - so the probe still returns a
        rate.
        """
        good = tmp_path / "g.bin"
        good.write_bytes(b"x" * (2 * 1024 * 1024))
        missing = str(tmp_path / "missing.bin")
        bw = core_hashing._probe_read_bw_multi([((missing, str(good)), 0), ((str(good),), 0)], 2)
        assert bw >= 0

    # --- interruption ----------------------------------------------------------
    #
    # Ctrl+C and a job's own exception both surface in the main thread's wait
    # on a future. Neither may wait for in-flight files to finish, nor leave a
    # worker reading once the caller has the exception.

    class _StubJobs:
        """
        Stand-ins for big files: a chunk every 10 ms for 5 s, recording start,
        thread and outcome (`done`, or `cancelled` when the progress callback
        raised). The job in `raise_after=(job, n)` instead raises
        KeyboardInterrupt once n jobs are under way - the signal arriving.
        """

        def __init__(self, count: int, raise_after: "tuple[int, int] | None" = None):
            self.started: list[int] = []
            self.outcomes: dict[int, str] = {}
            self.threads: dict[int, threading.Thread] = {}
            raiser, after = raise_after or (None, 0)

            def make(i: int):
                def job(mon):
                    self.started.append(i)
                    self.threads[i] = threading.current_thread()
                    if i == raiser:
                        deadline = time.monotonic() + 5
                        while len(self.started) <= after and time.monotonic() < deadline:
                            time.sleep(0.005)
                        self.outcomes[i] = "raised"
                        raise KeyboardInterrupt
                    try:
                        for _ in range(500):
                            mon(1)
                            time.sleep(0.01)
                    except core_hashing._Cancelled:
                        self.outcomes[i] = "cancelled"
                        raise
                    self.outcomes[i] = "done"
                    return i

                return job

            self.jobs = [make(i) for i in range(count)]
            self.paths = [f"/fake/{i}" for i in range(count)]
            self.sizes = [1] * count

    def test_interrupt_stops_in_flight_jobs_within_a_chunk(self, monkeypatch):
        """
        Parallel branch, 4 streams: job 0 on the warm-up thread, 1-3 on the
        pool, 4 waiting for job 0's slot, 5-7 queued when job 1 raises - while
        the controller is still waiting on job 0. Every started job is
        cancelled at its next chunk (none runs to its end), the queued ones
        never start, and every thread is joined before the exception reaches
        the caller.
        """
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=4000, cpu=8)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.1)  # long enough to take job 0
        stub = self._StubJobs(8, raise_after=(1, 3))
        start = time.perf_counter()
        with pytest.raises(KeyboardInterrupt):
            list(core_hashing.run_hash_jobs(stub.paths, stub.sizes, stub.jobs, lambda: 1000.0))
        assert time.perf_counter() - start < 2.0, "surfaced within a chunk, not after job 0's 5 s"
        assert stub.outcomes[1] == "raised"
        assert {0, 2, 3} <= set(stub.started) <= {0, 1, 2, 3, 4}
        assert all(stub.outcomes[i] == "cancelled" for i in stub.started if i != 1)
        assert not any(t.is_alive() for t in stub.threads.values())

    def test_pool_job_raising_surfaces_as_itself_while_the_runner_is_mid_file(self, monkeypatch):
        """
        A pool job's own exception reaches the consumer as that exception
        promptly.
        """
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=4000, cpu=8)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.1)  # takes job 0, a 5 s file
        stub = self._StubJobs(6)

        def boom(mon):
            raise OSError("disk gone")

        stub.jobs[2] = boom
        start = time.perf_counter()
        with pytest.raises(OSError, match="disk gone"):
            list(core_hashing.run_hash_jobs(stub.paths, stub.sizes, stub.jobs, lambda: 1000.0))
        assert time.perf_counter() - start < 2.0
        assert stub.outcomes[0] == "cancelled", "the runner's job was stopped, not hashed to its end"
        assert not any(t.is_alive() for t in stub.threads.values())

    def test_abandoned_run_leaves_no_worker_hashing(self, monkeypatch):
        """
        Sequential path: job 1 is mid-file on the warm-up thread when the
        consumer takes job 0's result and drops the iterator (GeneratorExit).
        """
        self._force(monkeypatch, seq_bw=1000, hash_bw=1000, read_bw_multi=100)  # collapse → sequential
        monkeypatch.setattr(
            core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.5
        )  # outlives job 0: job 1 is submitted inside the window
        stub = self._StubJobs(3)
        stub.jobs[0] = lambda mon: mon(1) or 0  # instant, so job 1 is submitted inside the window
        results = core_hashing.run_hash_jobs(stub.paths, stub.sizes, stub.jobs, lambda: 1000.0)
        assert isinstance(results, Generator)
        assert next(results) == 0
        results.close()
        assert stub.outcomes == {1: "cancelled"}
        assert stub.started == [1]
        assert not stub.threads[1].is_alive()

    def test_abandoned_parallel_run_leaves_no_worker_hashing(self, monkeypatch):
        """
        Parallel path: job 1 is mid-file on the warm-up thread and 2-5 on the
        pool, 6-7 queued, when the consumer takes job 0's result and drops the
        iterator. Every job in flight is cancelled at its next chunk, the queued
        ones never start, and no thread outlives the close.
        """
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=4000, cpu=8)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.1)  # outlives job 0: takes job 1 too
        stub = self._StubJobs(8)
        stub.jobs[0] = lambda mon: mon(1) or 0
        results = core_hashing.run_hash_jobs(stub.paths, stub.sizes, stub.jobs, lambda: 1000.0)
        assert isinstance(results, Generator)
        assert next(results) == 0
        time.sleep(0.05)  # the pool's workers have picked 2-5 by now
        start = time.perf_counter()
        results.close()
        assert time.perf_counter() - start < 2.0, "closed within a chunk, not after the 5 s files"
        assert set(stub.started) == {1, 2, 3, 4, 5}
        assert stub.outcomes == dict.fromkeys(stub.started, "cancelled")
        assert not any(t.is_alive() for t in stub.threads.values())

    def test_job_raising_on_the_warmup_thread_surfaces_to_the_consumer(self, monkeypatch):
        """
        A job that raises while the warm-up runner is hashing it reaches the
        consumer as that exception, promptly - the drainer must not wait on a
        runner that is never going to produce the result, and the controller
        must not go probing first.
        """
        self._force(monkeypatch, seq_bw=1000, hash_bw=1000, read_bw_multi=100)  # collapse → sequential
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 5.0)
        probed: list[int] = []
        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", lambda lanes, n, **kw: probed.append(1) or 100.0)

        def boom(mon):
            raise OSError("disk gone")

        jobs: list[core_hashing.HashJob[int]] = [lambda mon: mon(1) or 0, boom, lambda mon: 2]
        start = time.perf_counter()
        with pytest.raises(OSError, match="disk gone"):
            list(core_hashing.run_hash_jobs([f"/fake/{i}" for i in range(3)], [1] * 3, jobs, lambda: 1000.0))
        assert time.perf_counter() - start < 2.0
        assert probed == []

    # --- the measurement watch ------------------------------------------------
    #
    # The aggregate probe and the sequential warm-up both judge their (time,
    # bytes) feed with _RateWatch, so it is tested here on synthetic samples.
    # The probe's own tests below then pin that it acts on the verdict.

    PERIOD = 0.01
    # Feeds step one "window" at a time, twice the module's time floor, so no
    # test turns on float rounding at the boundary.
    WINDOW = core_hashing._AUTO_WINDOW_SECONDS * 2
    MIB = 1024 * 1024

    @classmethod
    def _feed(cls, rate_at, *, count=8):
        """
        Feed a watch a smooth stream at rate_at(step) bytes/sec, one sample per
        PERIOD, `count` window-steps long. Returns (watch, nbytes, elapsed, the
        elapsed time at which it first reported settled or None).
        """
        watch = core_hashing._RateWatch(cls.PERIOD)
        nbytes, t, settled_t = 0, 0.0, None
        watch.sample(t, nbytes)
        for i in range(count):
            per_sample = int(rate_at(i) * cls.PERIOD)
            for _ in range(round(cls.WINDOW / cls.PERIOD)):
                t += cls.PERIOD
                nbytes += per_sample
                watch.sample(t, nbytes)
                if watch.settled and settled_t is None:
                    settled_t = t
        return watch, nbytes, t, settled_t

    def test_rate_watch_settles_on_three_agreeing_windows(self):
        """
        A steady smooth feed is decided on the first three windows - one to
        establish the rate, two to agree with it - so a quiet SSD is
        characterised in ~0.5 s, and the estimate is that rate.
        """
        watch, nbytes, elapsed, settled_t = self._feed(lambda i: 500 * self.MIB)
        assert settled_t == pytest.approx(3 * core_hashing._AUTO_WINDOW_SECONDS, abs=2 * self.PERIOD)
        assert not watch.bursty
        assert watch.estimate(nbytes, elapsed) == pytest.approx(500 * self.MIB, rel=0.02)

    def test_rate_watch_never_settles_while_ramping(self):
        """
        A feed still ramping (each window measurably faster than the last, the
        NAS signature) never agrees, so the caller reads on to its cap.
        """
        # Each window 20% faster than the last - twice the tolerance, sustained.
        _watch, _n, _t, settled_t = self._feed(lambda i: 50 * self.MIB * 1.2**i)
        assert settled_t is None

    def test_rate_watch_reports_the_plateau_once_a_ramp_flattens(self):
        """
        Ramp, then plateau: the watch holds out through the ramp, settles only
        once the flat part has supplied three agreeing windows, and its
        estimate is the plateau's rate - not a mean that bakes the ramp in.
        """
        rates = [50, 60, 72, 86, 100, 100, 100, 100]  # MiB/s: ramps, then flat
        watch, nbytes, elapsed, settled_t = self._feed(lambda i: rates[i] * self.MIB, count=len(rates))
        assert settled_t is not None
        assert settled_t > 5 * self.WINDOW  # well into the flat part
        assert watch.estimate(nbytes, elapsed) == pytest.approx(100 * self.MIB, rel=0.02)
        assert nbytes / elapsed < 90 * self.MIB  # the mean would have under-read it

    def test_rate_watch_estimate_is_the_trailing_half_mean(self):
        """
        The estimate averages the trailing half of the measurement - past the
        start-up transient, over whatever the feed did since - so a stream that
        swings reports its mean, not its best stretch.
        """
        rates = [40] * 4 + [120, 80] * 2  # MiB/s: a slow start, then a feed that swings
        watch, nbytes, elapsed, _settled_t = self._feed(lambda i: rates[i] * self.MIB, count=len(rates))
        assert watch.estimate(nbytes, elapsed) == pytest.approx(100 * self.MIB, rel=0.02)

    def test_rate_watch_settles_at_a_collapsed_rate(self):
        """
        A collapsed-but-steady feed (seek-bound signature: 1 MiB chunks arriving
        regularly, far slower than the hash) is smooth, not bursty - its windows
        just stretch to the byte floor - and it settles too: the watch judges
        steadiness, not speed, so the probe exits early and reports the low
        rate that fires the seek-collapse gate upstream.
        """
        watch, nbytes, elapsed, settled_t = self._feed(lambda i: 40 * self.MIB, count=16)
        assert settled_t is not None
        assert not watch.bursty
        assert watch.estimate(nbytes, elapsed) == pytest.approx(40 * self.MIB, rel=0.05)

    def test_rate_watch_never_settles_on_noise(self):
        """
        A noisy smooth feed never agrees three times running, so noise can
        never end a measurement on an unrepresentative sample; the estimate is
        still its trailing-half mean, inside the feed's range.
        """
        rates = [100, 40, 130, 55, 120, 45, 140, 60]  # MiB/s
        watch, nbytes, elapsed, settled_t = self._feed(lambda i: rates[i] * self.MIB, count=len(rates))
        assert settled_t is None
        assert 40 * self.MIB < watch.estimate(nbytes, elapsed) < 140 * self.MIB

    def test_rate_watch_short_feed_falls_back_to_the_mean(self):
        """
        A feed too short for a trailing half (the whole job finished inside
        the window, or nothing was sampled at all) is bytes/elapsed, and a
        zero elapsed (clock granularity) must not divide by zero.
        _warmup_seq_bw is that estimate behind a mockable seam.
        """
        watch = core_hashing._RateWatch(self.PERIOD)
        assert core_hashing._warmup_seq_bw(watch, 1000, 2.0) == pytest.approx(500.0)
        assert core_hashing._warmup_seq_bw(watch, 1000, 0.0) == float("inf")
        watch.sample(0.0, 0)
        watch.sample(0.01, 1000)
        assert core_hashing._warmup_seq_bw(watch, 1000, 2.0) == pytest.approx(500.0)

    def _bursty_feed(self, burst_at, *, gap_samples=10, count=120):
        """
        Feed a watch the SMB signature: burst_at(k) bytes land in one sample,
        then nothing for gap_samples. Returns (watch, nbytes, elapsed).
        """
        watch = core_hashing._RateWatch(self.PERIOD)
        nbytes, t = 0, 0.0
        watch.sample(t, nbytes)
        for k in range(count):
            for _ in range(gap_samples):
                t += self.PERIOD
                watch.sample(t, nbytes)
            t += self.PERIOD
            nbytes += burst_at(k)
            watch.sample(t, nbytes)
        return watch, nbytes, t

    def test_rate_watch_bursty_feed_never_settles_and_reports_its_trailing_half(self):
        """
        An SMB client hands over tens of MiB at a time with long stalls between:
        such a feed is classed bursty, and is estimated by the mean over the
        trailing half of the measurement - past the slow start, averaged over
        many bursts.
        """
        # 60 bursts of 20 MiB, then 60 of 40 MiB: a slow start, then the real rate.
        watch, nbytes, elapsed = self._bursty_feed(lambda k: (20 if k < 60 else 40) * self.MIB)
        assert watch.bursty
        assert not watch.settled
        late = 40 * self.MIB / (11 * self.PERIOD)
        assert watch.estimate(nbytes, elapsed) == pytest.approx(late, rel=0.05)
        assert nbytes / elapsed < 0.8 * late  # the whole-window mean would have under-read it

    def test_rate_watch_regular_slow_feed_is_not_bursty(self):
        """
        A slow disk handing over one chunk every few samples is regular, not
        bursty: gaps shorter than a few chunks' worth at its own rate are not
        stalls, so the seek-bound probe keeps its early exit.
        """
        watch = core_hashing._RateWatch(self.PERIOD)
        nbytes, t = 0, 0.0
        watch.sample(t, nbytes)
        for _ in range(400):  # 1 MiB every 2.5 samples: ~40 MiB/s at 10 ms sampling
            for _ in range(2):
                t += self.PERIOD
                watch.sample(t, nbytes)
            t += self.PERIOD * 0.5
            nbytes += self.MIB
            watch.sample(t, nbytes)
        assert watch.stalls == 0
        assert not watch.bursty

    class _EndlessFile:
        """
        File-like stream handing back full chunks as fast as it is asked (or
        one every `delay` seconds); `fd` is a real descriptor whose size says
        "more than a chunk", so the probe takes the ring path on it.
        """

        def __init__(self, fd, delay=0.0):
            self._fd, self._delay = fd, delay

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def fileno(self):
            return self._fd

        def seek(self, offset):
            pass

        def readinto(self, buf):
            if self._delay:
                time.sleep(self._delay)
            return len(buf)

    @staticmethod
    def _sparse_fd(tmp_path):
        """A descriptor on a 2 MiB sparse file: fstat sees a multi-chunk file, nothing is really stored."""
        big = tmp_path / "endless.bin"
        with big.open("wb") as fh:
            fh.truncate(2 * 1024 * 1024)
        return os.open(big, os.O_RDONLY)

    def _probe_with_watch(self, tmp_path, monkeypatch, settled, *, cap_s):
        """
        Run a 4-stream probe over endless fake streams (module-level `open`
        shadowed) with a _RateWatch stubbed to be settled or never settled, and
        to estimate 123.0. Returns (reported bw, elapsed).
        """
        fd = self._sparse_fd(tmp_path)
        monkeypatch.setattr(core_hashing, "open", lambda path, mode: self._EndlessFile(fd), raising=False)
        monkeypatch.setattr(core_hashing, "_AUTO_PROBE_MAX_SECONDS", cap_s)
        watch = SimpleNamespace(
            sample=lambda now, nbytes: None, settled=settled, estimate=lambda nbytes, elapsed: 123.0
        )
        monkeypatch.setattr(core_hashing, "_RateWatch", lambda period: watch)
        start = time.perf_counter()
        try:
            bw = core_hashing._probe_read_bw_multi([((f"/fake/{i}",), 0) for i in range(4)], 4)
        finally:
            os.close(fd)
        return bw, time.perf_counter() - start

    def test_probe_multi_stops_streams_once_settled(self, tmp_path, monkeypatch):
        """
        A settled watch ends the probe long before the cap - the early exit a
        quiet SSD gets - and the watch's estimate is what the probe reports.
        """
        bw, elapsed = self._probe_with_watch(tmp_path, monkeypatch, True, cap_s=2.0)
        assert bw == 123.0
        assert elapsed < 1.0, f"settled must not read to the cap, took {elapsed:.2f}s"

    def test_probe_multi_reads_to_the_cap_without_settling(self, tmp_path, monkeypatch):
        """
        With no settled verdict (a bursty or still-ramping feed), the probe
        reads to the cap.
        """
        bw, elapsed = self._probe_with_watch(tmp_path, monkeypatch, False, cap_s=0.3)
        assert bw == 123.0
        assert elapsed >= 0.3, f"must read to the cap, exited at {elapsed:.2f}s"

    def test_probe_multi_counts_the_running_warmup_job_as_a_stream(self, tmp_path, monkeypatch):
        """
        Probed while the warm-up's last job is still hashing, the probe starts
        one stream fewer and counts that job's bytes - the volume sees N
        streams either way - and the lane it held back takes the job's place
        the moment the job ends, so the aggregate never drops to N-1 streams.
        """
        fd = self._sparse_fd(tmp_path)
        opened: list[float] = []
        probing = threading.Event()
        ended: list[float] = []

        def fake_open(path, mode):
            opened.append(time.perf_counter())
            probing.set()
            return self._EndlessFile(fd, delay=0.05)  # slow fakes: the streams' own bytes stay small

        monkeypatch.setattr(core_hashing, "open", fake_open, raising=False)
        monkeypatch.setattr(core_hashing, "_AUTO_PROBE_MAX_SECONDS", 0.5)
        watch = SimpleNamespace(sample=lambda now, nbytes: None, settled=False, estimate=lambda nbytes, elapsed: nbytes)
        monkeypatch.setattr(core_hashing, "_RateWatch", lambda period: watch)

        progress = core_hashing._Progress()
        warm = core_hashing._Warmup()

        def job(mon):
            probing.wait(5)  # the probe counts the job's bytes from its own start
            mon(100 * self.MIB)
            time.sleep(0.2)
            ended.append(time.perf_counter())
            return 0

        jobs: list[core_hashing.HashJob[int]] = [job]
        with ThreadPoolExecutor(max_workers=1) as ex:
            warm._fut = ex.submit(warm.run, jobs, progress, float("inf"))
            try:
                total = core_hashing._probe_read_bw_multi(
                    [((f"/fake/{i}",), 0) for i in range(4)], 4, companion=(progress, warm)
                )
            finally:
                os.close(fd)
        assert len(opened) == 4
        assert max(opened[:3]) < ended[0], "three streams start beside the running job"
        assert opened[3] >= ended[0], "the fourth only once the job has ended"
        assert total >= 100 * self.MIB, "the job's bytes count (the slow fakes read a few MiB each at most)"

    def test_probe_lanes_interleave_files_from_the_middle_or_the_front(self):
        """
        With enough big files every stream gets its own lane: lane k is every
        N-th of the remaining files from the middle onwards, wrapping round to
        the first, so the streams read N adjacent files at once (a parallel
        window's access pattern) and own ~1/N of the job each. A sequential
        run's re-measure asks for the front instead - the files the pass
        reaches next.
        """
        paths = [f"/v/f{i}" for i in range(10)]
        assert core_hashing._probe_lanes(paths, [10**9] * 10, 4) == [
            (("/v/f5", "/v/f9", "/v/f3"), 0),
            (("/v/f6", "/v/f0", "/v/f4"), 0),
            (("/v/f7", "/v/f1"), 0),
            (("/v/f8", "/v/f2"), 0),
        ]
        assert core_hashing._probe_lanes(paths, [10**9] * 10, 4, front=True) == [
            (("/v/f0", "/v/f4", "/v/f8"), 0),
            (("/v/f1", "/v/f5", "/v/f9"), 0),
            (("/v/f2", "/v/f6"), 0),
            (("/v/f3", "/v/f7"), 0),
        ]

    def test_probe_lanes_slice_offsets_when_files_are_few(self):
        """
        A job of one or two huge files still yields stream_count lanes: the
        files sliced at evenly spaced offsets, so the seek-collapse probe works
        even when a cache-cold file per stream doesn't exist. Nothing left
        yields nothing rather than crashing.
        """
        assert core_hashing._probe_lanes(["/v/a", "/v/b"], [8_000, 8_000], 4) == [
            (("/v/b",), 0),
            (("/v/b",), 4_000),
            (("/v/a",), 0),
            (("/v/a",), 4_000),
        ]
        assert core_hashing._probe_lanes(["/v/only"], [9_000], 2) == [(("/v/only",), 0), (("/v/only",), 4_500)]
        assert core_hashing._probe_lanes([], [], 4) == []

    def test_probe_lanes_skip_sidecars_and_spread_small_files(self):
        """
        Sidecars never take a stream: a card of clips interleaved with .xml
        files probes the clips only (streams on 4 KB files would hit EOF after
        one read). When no file is big enough to feed a stream (stills, image
        sequences) every file takes part, hundreds per lane, adjacent frames
        across the lanes.
        """
        clip = core_hashing._AUTO_PROBE_LANE_BYTES
        paths = [f"/v/{name}" for i in range(6) for name in (f"c{i}.mxf", f"c{i}.xml")]
        sizes = [clip, 4_182] * 6
        assert core_hashing._probe_lanes(paths, sizes, 4) == [
            (("/v/c3.mxf", "/v/c1.mxf"), 0),
            (("/v/c4.mxf", "/v/c2.mxf"), 0),
            (("/v/c5.mxf",), 0),
            (("/v/c0.mxf",), 0),
        ]

        frames = [f"/v/seq.{i:05d}.dpx" for i in range(1000)]
        lanes = core_hashing._probe_lanes(frames, [3 * 1024 * 1024] * 1000, 4)
        assert [len(files) for files, _ in lanes] == [250, 250, 250, 250]
        assert [files[0] for files, _ in lanes] == [f"/v/seq.{i:05d}.dpx" for i in (500, 501, 502, 503)]
        assert lanes[0][0][1] == "/v/seq.00504.dpx"

    def test_no_probe_when_the_warmup_finishes_the_job(self, monkeypatch):
        """
        The warm-up runs first; a job it gets through inside its window (a few
        files that hash in moments) leaves nothing to parallelise, so the
        controller hands over the results without probing the disk or waiting
        out the cap.
        """
        self._force(monkeypatch, seq_bw=1000, hash_bw=1000, read_bw_multi=4000)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 5.0)
        probed: list[int] = []
        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", lambda lanes, n, **kw: probed.append(1) or 4000.0)
        threads: dict[int, threading.Thread] = {}

        def make(i):
            def job(mon):
                threads[i] = threading.current_thread()
                mon(1)
                return i

            return job

        start = time.perf_counter()
        results = list(
            core_hashing.run_hash_jobs(
                [f"/fake/{i}" for i in range(3)], [1] * 3, [make(i) for i in range(3)], lambda: 1000.0
            )
        )
        assert results == [0, 1, 2]
        assert probed == [], "nothing left to decide on, so nothing to probe"
        assert time.perf_counter() - start < 2.0, "the window must close when the jobs run out, not at the cap"
        assert len({*threads.values()}) == 1, "every job ran on the one warm-up thread"
        assert threads[0] is not threading.current_thread()

    def test_warmup_job_overlaps_the_probe_and_the_pool_in_order(self, monkeypatch):
        """
        Parallel branch with the warm-up's last job still hashing when the
        window closes (a 100 GB first file): the probe takes that job as one of
        its streams and lanes only the files after it, the pool starts without
        waiting for it, and its result is still yielded first - output order is
        input order whatever finishes when.
        """
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=4000, cpu=8)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.1)  # closes while job 0 is mid-file
        seen: dict = {}

        def probe(lanes, n, companion):
            _progress, warm = companion
            seen["job running"] = not warm.done()
            seen["laned"] = {path for files, _offset in lanes for path in files}
            return 4000.0

        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", probe)
        timeline: dict[int, tuple[float, float, threading.Thread]] = {}

        def make(i, chunks):
            def job(mon):
                t0 = time.perf_counter()
                for _ in range(chunks):
                    mon(1)
                    time.sleep(0.01)
                timeline[i] = (t0, time.perf_counter(), threading.current_thread())
                return i

            return job

        jobs = [make(0, 40), *(make(i, 1) for i in range(1, 8))]
        results = list(core_hashing.run_hash_jobs([f"/fake/{i}" for i in range(8)], [1] * 8, jobs, lambda: 1000.0))
        assert results == list(range(8))
        assert seen["job running"], "the probe found the warm-up's job still hashing - its companion stream"
        assert "/fake/0" not in seen["laned"], "lanes are carved from the files after the warm-up's"
        assert max(t0 for i, (t0, _end, _t) in timeline.items() if i) < timeline[0][1], (
            "the pool did not wait for job 0"
        )
        assert all(t is not timeline[0][2] for i, (_t0, _end, t) in timeline.items() if i)

    def test_pool_holds_a_slot_for_the_runners_job(self, monkeypatch):
        """
        The probe counts the runner's still-running job as one of its streams,
        so the pool does too: 4 workers decided, 3 pool files beside job 0 and
        4 once it ends - never 5 streams on the volume.
        """
        self._force(monkeypatch, seq_bw=800, hash_bw=1000, read_bw_multi=4000, cpu=8)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.1)  # closes while job 0 is mid-file
        calls = self._spy_pool(monkeypatch)
        jobs, sizes, _threads = self._timed_jobs([0.6] + [0.2] * 16)
        spans: dict[int, tuple[float, float]] = {}

        def timed(i, job):
            def wrapped(mon):
                t0 = time.perf_counter()
                try:
                    return job(mon)
                finally:
                    spans[i] = (t0, time.perf_counter())

            return wrapped

        assert self._run([timed(i, job) for i, job in enumerate(jobs)], sizes) == list(range(17))
        assert calls == [4]

        def streams(at, pool_only=False):
            return sum(t0 <= at < end for i, (t0, end) in spans.items() if i or not pool_only)

        starts = [t0 for t0, _end in spans.values()]
        assert max(streams(t) for t in starts) == 4, "the runner's job and the pool share the 4 streams"
        job0_end = spans[0][1]
        assert max(streams(t, pool_only=True) for t in starts if t < job0_end) == 3
        assert max(streams(t, pool_only=True) for t in starts if t >= job0_end) == 4, "the slot comes back"

    def test_pool_is_judged_while_the_runners_job_still_holds_the_order(self, monkeypatch):
        """
        The judgement doesn't wait for the in-order results: with the runner's
        job 0 (a huge first file) still hashing and every pool result queued
        behind it, the pool's measurement closes on a poll and demotes while job
        0 is mid-file. Output order still holds: 0, then the pool's files in
        flight, then the rest on the main thread.
        """
        self._force(monkeypatch, seq_bw=1e18, hash_bw=1e18, read_bw_multi=1e30, cpu=8, recheck=1)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.1)  # closes while job 0 is mid-file
        monkeypatch.setattr(core_hashing, "_AUTO_POLL_SECONDS", 0.01)
        closed_at: list[float] = []
        calls = self._spy_pool(monkeypatch, on_close=lambda: closed_at.append(time.perf_counter()))
        jobs, sizes, threads = self._timed_jobs([0.6] + [0.02] * 40)
        ended: dict[int, float] = {}

        def ending(i, job):
            def wrapped(mon):
                try:
                    return job(mon)
                finally:
                    ended[i] = time.perf_counter()

            return wrapped

        assert self._run([ending(i, job) for i, job in enumerate(jobs)], sizes, lambda: 1e18) == list(range(41))
        assert calls == [8]
        assert closed_at[0] < ended[0], "the pool was judged before the runner's job ended"
        on_main = {i for i, t in threads.items() if t is threading.current_thread()}
        assert on_main == set(range(min(on_main), 41)), "the main thread took the rest, from the first never started"
        assert 9 <= min(on_main) <= 17, "8 workers had their files in flight when the queue was cancelled"
        assert all(t is not threads[0] for i, t in threads.items() if i)

    # --- periodic re-measurement
    # -----------------------------------------------
    #
    # Every _AUTO_REMEASURE_SECONDS the controller measures the other mode on
    # the next files and decides again. Zeroed here, with the pool's measurement
    # floor at one byte, it fires at the first poll (parallel) or job boundary
    # (sequential); the seams hand out one value per measurement. The poll is
    # longer than the 10 ms first job, so the first look comes after its result,
    # and shorter than the 100 ms ones, so it comes while the pool's first
    # `workers` jobs are still running: stopping the pool drains those, and the
    # resume index is pinned.

    def _remeasuring(self, monkeypatch, *, seq_bws, read_multis, hash_bw=1000):
        self._force(monkeypatch, seq_bw=seq_bws[0], hash_bw=hash_bw, read_bw_multi=read_multis[0], cpu=8, recheck=1)
        monkeypatch.setattr(core_hashing, "_AUTO_REMEASURE_SECONDS", 0.0)
        monkeypatch.setattr(core_hashing, "_AUTO_REMEASURE_MIN_REMAINING_SECONDS", 0.0)
        monkeypatch.setattr(core_hashing, "_AUTO_POLL_SECONDS", 0.04)
        seqs = itertools.chain(seq_bws, itertools.repeat(seq_bws[-1]))
        multis = itertools.chain(read_multis, itertools.repeat(read_multis[-1]))
        seen = SimpleNamespace(seq=[], probes=[])

        def seq(*_):
            seen.seq.append(next(seqs))
            return seen.seq[-1]

        def probe(lanes, n, companion=None):
            seen.probes.append((lanes, companion))
            return next(multis)

        monkeypatch.setattr(core_hashing, "_warmup_seq_bw", seq)
        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", probe)
        return seen

    @staticmethod
    def _timed_jobs(durations):
        """
        One job per duration (seconds, as 10 ms chunks of a byte each), each
        recording the thread it ran on; returns (jobs, sizes, threads).
        """
        threads: dict[int, threading.Thread] = {}
        chunks = [round(secs / 0.01) for secs in durations]

        def make(i):
            def job(mon):
                threads[i] = threading.current_thread()
                mon(1)
                for _ in range(chunks[i]):
                    time.sleep(0.01)
                    mon(1)
                return i

            return job

        return [make(i) for i in range(len(durations))], [1 + c for c in chunks], threads

    def _run(self, jobs, sizes, calibrate=lambda: 1000.0, *, pause=0.0):
        """
        Drive the controller to the end. `pause` sleeps between results: it
        holds the controller's next measurement back until the pool's workers
        have taken whatever the queue had for them.
        """
        out = []
        for result in core_hashing.run_hash_jobs([f"/fake/{i}" for i in range(len(jobs))], sizes, jobs, calibrate):
            out.append(result)
            if pause:
                time.sleep(pause)
        return out

    def test_parallel_run_remeasures_sequential_on_the_warmup_thread_and_keeps_order(self, monkeypatch):
        """
        Running parallel, a re-measure stops the pool's queue, lets the files
        in flight finish and hashes the next job alone on the warm-up thread,
        exactly as the warm-up did: a long one overlaps the next pool and its
        result still goes out first; a run of short ones that uses up the job
        is handed over at the end. Output order is input order throughout,
        and a new pool carries on when parallel still wins.
        """
        seen = self._remeasuring(monkeypatch, seq_bws=[1e-3], read_multis=[4000])
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.03)  # takes job 0, then 6, then 12-13
        calls = self._spy_pool(monkeypatch)
        # Pool 1 over 1-13: 1 is instant, so 2-5 are in flight when the
        # controller - back from job 0 - stops it; 6-13 never start. Pool 2 over
        # 7-13 likewise leaves 12-13 to the last warm-up.
        jobs, sizes, threads = self._timed_jobs([0.06, 0, 0.1, 0.1, 0.1, 0.1, 0.06, 0, 0.1, 0.1, 0.1, 0.1, 0, 0])
        assert self._run(jobs, sizes) == list(range(14))
        runner = threads[0]
        assert runner is not threading.current_thread()
        assert {i for i, t in threads.items() if t is runner} == {0, 6, 12, 13}
        assert calls == [4, 4]
        assert len(seen.seq) == 3
        assert len(seen.probes) == 1

    def test_parallel_run_goes_sequential_when_the_remeasured_baseline_catches_up(self, monkeypatch):
        """
        PAR → SEQ: the re-measured sequential rate leaves the pool's own rate
        under the margin, so the rest - from the first job the pool never
        started - runs on the main thread, where each later re-measure repeats
        the start-up measurement on the files ahead and, with the aggregate
        collapsed, stays sequential.
        """
        seen = self._remeasuring(monkeypatch, seq_bws=[1e-3, 1e18], read_multis=[4000, 1e-3])
        calls = self._spy_pool(monkeypatch)
        # 0 ends first; by the time the paused consumer lets the controller
        # judge it, 1-4 are in flight and 5-7 queued.
        jobs, sizes, threads = self._timed_jobs([0.01, 0.1, 0.1, 0.1, 0.1, 0, 0, 0])
        assert self._run(jobs, sizes, pause=0.02) == list(range(8))
        assert {i for i, t in threads.items() if t is threading.current_thread()} == {5, 6, 7}
        assert calls == [4]
        assert len(seen.seq) == 4  # start-up, the parallel re-measure, then a warm-up per sequential re-measure
        assert len(seen.probes) == 3
        lanes, companion = seen.probes[1]
        assert lanes[0][0][0] == "/fake/6"
        assert companion is not None

    def test_sequential_run_goes_parallel_when_the_reprobed_aggregate_opens_up(self, monkeypatch):
        """
        SEQ → PAR: the re-measure hashes the next job alone on the warm-up
        thread, probes the files after it beside that job and, finding the
        volume rewarding concurrency after all, hands the rest to a pool -
        which starts while that job is still running and yields after it.
        """
        seen = self._remeasuring(monkeypatch, seq_bws=[1000, 1e-3], read_multis=[100, 4000])
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.03)  # takes job 0, then 2, then 8-10
        calls = self._spy_pool(monkeypatch)
        calibrated: list[int] = []
        jobs, sizes, threads = self._timed_jobs([0.06, 0.01, 0.06, 0, 0.1, 0.1, 0.1, 0.1, 0, 0, 0])
        assert self._run(jobs, sizes, lambda: calibrated.append(1) or 1000.0) == list(range(11))
        runner = threads[0]
        assert {i for i, t in threads.items() if t is threading.current_thread()} == {1}
        assert {i for i, t in threads.items() if t is runner} == {0, 2, 8, 9, 10}
        assert calls == [4]
        assert len(calibrated) == 2
        assert len(seen.seq) == 3
        assert len(seen.probes) == 2
        lanes, companion = seen.probes[1]
        assert lanes[0][0][0] == "/fake/3"
        assert companion is not None

    def test_pool_demotes_below_the_collapse_line_not_within_noise(self, monkeypatch):
        """
        A measurement a little under the baseline is noise and the pool carries
        on; a stretch under the measurement floor is not judged on its own but
        folded into the next; one under the collapse line demotes to sequential
        at once.
        """
        self._force(monkeypatch, seq_bw=1000, hash_bw=1000, read_bw_multi=4000, cpu=8, recheck=100)
        clock = SimpleNamespace(now=1000.0)  # virtual time: the measured rates are exact
        monkeypatch.setattr(
            core_hashing,
            "time",
            SimpleNamespace(perf_counter=lambda: clock.now, sleep=lambda s: setattr(clock, "now", clock.now + s)),
        )
        # Bytes per result, half a second each: 0.96, 0.94, (under the floor), then 800 over 1 s = 0.80 x the baseline.
        plan = iter([480, 470, 1, 799])
        state = {"in_pool": False}

        class FakePool:
            """
            A pool that hands over one result per call, synchronously, feeding
            the plan to the counter.
            """

            def __init__(self, jobs, workers, progress, beside=None):
                self._jobs, self._progress = jobs, progress
                self.taken, self.closed, self.failure = len(jobs), False, None
                self._yielded = 0

            @property
            def pending(self):
                return self._yielded < self.taken

            def results(self, timeout=None):
                job = self._jobs[self._yielded]
                self._yielded += 1
                self._progress.add(next(plan))
                clock.now += 0.5
                state["in_pool"] = True
                try:
                    yield job(lambda _n: None)
                finally:
                    state["in_pool"] = False

            def close(self):
                self.closed = True
                self.taken = self._yielded  # nothing in flight in a synchronous pool
                return self.taken

            def join(self):
                pass

            def abort(self):
                pass

        monkeypatch.setattr(core_hashing, "_Pool", FakePool)
        where: dict[int, bool] = {}

        def make(i):
            def job(mon):
                where[i] = state["in_pool"]
                mon(1)
                return i

            return job

        jobs = [make(i) for i in range(20)]
        assert self._run(jobs, [1] * 20) == list(range(20))
        assert [i for i in range(20) if where[i]] == list(range(4)), "four results in the pool, then sequential"

    def test_fast_demotion_lasts_until_the_next_remeasure(self, monkeypatch):
        """
        A measurement under the collapse line demotes at once - the pool's
        queue is cancelled and the files in flight finish - and the next
        re-measure probes again and, finding the aggregate still there, starts
        a new pool.
        """
        seen = self._remeasuring(monkeypatch, seq_bws=[1e18, 1e-3], read_multis=[1e30], hash_bw=1e18)
        started: set[int] = set()
        changed = threading.Condition()
        demoted = threading.Event()

        def pool_is_busy():
            # Job 0 and the eight files in flight behind it (9), then the
            # second pool's seven (17): a pool is judged with its workers busy,
            # however slowly the threads start.
            with changed:
                changed.wait_for(lambda: len(started) in (9, 17), 5)

        calls = self._spy_pool(monkeypatch, on_close=demoted.set, before_results=pool_is_busy)
        # 8 workers: 0 ends first and is judged while 1-8 are in flight, held
        # there until the demotion; 9 is the first job never started, so it is
        # the one sequential job before the re-measure promotes again.
        timed, sizes, threads = self._timed_jobs([0.01] + [0.1] * 16)

        def held(i, job):
            def wrapped(mon):
                with changed:
                    started.add(i)
                    changed.notify_all()
                if i:
                    demoted.wait(5)
                return job(mon)

            return wrapped

        jobs = [held(i, job) for i, job in enumerate(timed)]
        assert self._run(jobs, sizes, lambda: 1e18, pause=0.02) == list(range(17))
        assert {i for i, t in threads.items() if t is threading.current_thread()} == {9}
        assert calls == [8, 8]
        assert len(seen.probes) == 2

    def test_remeasure_is_due_after_the_interval_with_enough_work_left(self, monkeypatch):
        monkeypatch.setattr(core_hashing, "_AUTO_REMEASURE_SECONDS", 300.0)
        monkeypatch.setattr(core_hashing, "_AUTO_REMEASURE_MIN_REMAINING_SECONDS", 120.0)
        now = time.perf_counter()
        assert core_hashing._remeasure_due(now - 301, remaining=1200, rate=10)
        assert not core_hashing._remeasure_due(now - 299, remaining=1200, rate=10)
        assert not core_hashing._remeasure_due(now - 301, remaining=1199, rate=10)

    def test_warmup_rate_counts_only_its_own_bytes_mid_run(self, monkeypatch):
        """
        A re-measure runs the warm-up mid-run, with the counter already far
        along: the rate it reports comes from this measurement's bytes alone.
        """
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.1)
        progress = core_hashing._Progress()
        progress.add(10**12)

        def job(mon):
            mon(1000)  # everything up front, then nothing: the estimator's plain nbytes/elapsed fallback
            time.sleep(0.2)
            return 0

        jobs: list[core_hashing.HashJob[int]] = [job]
        with ThreadPoolExecutor(max_workers=1) as ex:
            warm, seq_bw = core_hashing._warmup(jobs, ex, progress)
            assert list(warm.results()) == [0]
        assert seq_bw < 1e6, f"{seq_bw:.0f} B/s: the run's earlier bytes leaked into the measurement"

    def test_chain_progress_feeds_both_consumers(self):
        """
        A job's single progress callable must reach the caller's bar AND the
        controller's counter - and collapse to just the counter when the caller
        didn't ask for progress.
        """
        seen: list[int] = []
        counter = core_hashing._Progress()
        both = core_hashing.chain_progress(seen.append, counter.add)
        both(3)
        both(4)
        assert seen == [3, 4]
        assert counter.bytes == 7
        unchained = core_hashing.chain_progress(None, counter.add)
        unchained(5)
        assert counter.bytes == 12  # None caller-side callback collapses to the counter alone

    def test_progress_counter_is_thread_safe(self):
        """
        Parallel windows feed one counter from several workers; increments must
        not be lost.
        """
        counter = core_hashing._Progress()

        def bump(_):
            for _ in range(1000):
                counter.add(1)

        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(bump, range(8)))
        assert counter.bytes == 8000

    def test_calibrate_hash_bandwidth_is_positive_and_finite(self):
        """
        The real in-RAM calibration (mocked everywhere else) returns a usable
        bytes/sec figure - for a single format and for seal's combined
        read-once multi-hash.
        """
        for names in (["md5"], ["md5", "xxh64"]):
            factories = [ALGORITHMS[n].factory for n in names]
            assert 0 < core_hashing.calibrate_hash_bandwidth(factories) < float("inf")

    def test_probe_read_bw_falls_through_when_files_smaller_than_floor(self, tmp_path):
        """
        When the byte/time floors are never reached, the probe reads every file
        and returns the rate over what it managed to read (the fall-through
        return).
        """
        small = tmp_path / "s.bin"
        small.write_bytes(b"x" * 4096)
        # The default byte floor is 128 MiB, so a 4 KiB file never trips the
        # early return - the loop exhausts the file list and returns
        # read/elapsed.
        bw = core_hashing._probe_read_bw([str(small)])
        assert bw > 0


class TestGetHashes:
    """The read-once multi-hash loop (reader thread + ring) and its contract."""

    def test_on_progress_reports_each_chunk(self, tmp_path, monkeypatch):
        """
        get_hashes invokes on_progress with the byte count of every chunk read,
        so the totals add up to the file size across multiple chunks.
        """
        monkeypatch.setattr(core_hashing, "HASH_CHUNK_SIZE", 1024)
        f = tmp_path / "big.bin"
        f.write_bytes(b"y" * 4096)
        chunks: list[int] = []
        core_hashing.get_hashes(str(f), [ALGORITHMS["md5"].factory], on_progress=chunks.append)
        assert sum(chunks) == 4096
        assert len(chunks) == 4  # 4096 / 1024

    @pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025, 2048, 10 * 1024 + 7])
    @pytest.mark.parametrize("read_ahead", [None, 1, 2, 64])
    def test_digests_match_hashlib_at_every_boundary(self, tmp_path, monkeypatch, size, read_ahead):
        """
        Whatever the ring depth, the inline path (<= one chunk) and the
        threaded path (more) produce exactly hashlib's digests - including the
        empty file, a chunk-boundary file and a ragged last chunk - and the
        progress feed totals the file size.
        """
        monkeypatch.setattr(core_hashing, "HASH_CHUNK_SIZE", 1024)
        data = os.urandom(size)
        f = tmp_path / "f.bin"
        f.write_bytes(data)
        seen: list[int] = []
        got = core_hashing.get_hashes(
            str(f), [hashlib.md5, hashlib.sha1], on_progress=seen.append, read_ahead=read_ahead
        )
        assert got == [hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest()]
        assert sum(seen) == size

    def test_reader_errors_surface_and_thread_never_outlives_the_call(self, tmp_path, monkeypatch):
        """
        A read failure on the reader thread is raised to the caller; whether the
        reader fails, the consumer bails out mid-file, or the file completes,
        the file handle is closed by the time get_hashes returns and no reader
        thread is left behind.
        """
        monkeypatch.setattr(core_hashing, "HASH_CHUNK_SIZE", 1024)
        f = tmp_path / "f.bin"
        f.write_bytes(b"z" * (64 * 1024))

        class Boom(OSError):
            pass

        handles = []
        fail_at = {"n": 0}  # 0 = never
        real_open = open

        def spy_open(path, mode="r", *a, **k):
            fh = real_open(path, mode, *a, **k)
            handles.append(fh)
            reads = {"n": 0}
            orig = fh.readinto

            def readinto(buf):
                reads["n"] += 1
                if reads["n"] == fail_at["n"]:
                    raise Boom("disk gone")
                return orig(buf)

            fh.readinto = readinto
            return fh

        monkeypatch.setattr("builtins.open", spy_open)

        fail_at["n"] = 3
        with pytest.raises(Boom):
            core_hashing.get_hashes(str(f), [hashlib.md5])

        # Consumer bails out (e.g. the controller's cancel raising from the
        # progress callback) while the reader is ahead of it.
        fail_at["n"] = 0

        def bail(_n):
            raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            core_hashing.get_hashes(str(f), [hashlib.md5], on_progress=bail, read_ahead=8)

        assert core_hashing.get_hashes(str(f), [hashlib.md5]) == [hashlib.md5(b"z" * (64 * 1024)).hexdigest()]

        assert len(handles) == 3
        assert all(fh.closed for fh in handles)
        assert not [t for t in threading.enumerate() if t.name == "get_hashes-reader"]

    @pytest.mark.parametrize(("workers", "depth"), [(1, 64), (2, 64), (4, 64), (8, 64), (12, 42), (16, 32), (128, 4)])
    def test_worker_read_ahead_splits_the_budget(self, workers, depth):
        """Per-worker depth is the 512-chunk budget split across the pool, clamped to [4, 64]."""
        assert core_hashing._worker_read_ahead(workers) == depth

    def test_read_ahead_deep_sequential_budgeted_in_parallel_workers(self, tmp_path, monkeypatch):
        """
        The ring is deep on the sequential path (main thread, warm-up thread)
        and the pool's share of the budget on _Pool's threads; an explicit
        read_ahead wins over the policy.
        """
        seen: list[int] = []
        real = core_hashing.get_hashes

        def spy(path, factories, on_progress=None, read_ahead=None):
            seen.append(core_hashing._current_read_ahead() if read_ahead is None else read_ahead)
            return real(path, factories, on_progress, read_ahead)

        monkeypatch.setattr(core_hashing, "get_hashes", spy)
        f = tmp_path / "f.bin"
        f.write_bytes(b"q" * 4096)
        core_hashing.get_hashes(str(f), [hashlib.md5])
        core_hashing.get_hashes(str(f), [hashlib.md5], read_ahead=3)
        assert seen == [core_hashing.READ_AHEAD_DEEP, 3]

        seen.clear()
        progress = core_hashing._Progress()
        jobs: list[core_hashing.HashJob[list[str]]] = [
            (lambda mon, p=str(f): core_hashing.get_hashes(p, [hashlib.md5], on_progress=mon)) for _ in range(4)
        ]
        monkeypatch.setattr(core_hashing, "READ_AHEAD_BUDGET", 16)
        pool = core_hashing._Pool(jobs, 2, progress)
        list(pool.results())
        pool.join()
        assert seen == [8] * 4  # 16 // 2 workers
        # Back on this thread the policy is still deep.
        assert core_hashing._current_read_ahead() == core_hashing.READ_AHEAD_DEEP


class _ByteSum:
    """
    Toy Hasher implementation registered nowhere: any object exposing
    update/hexdigest must be accepted as a factory product.
    """

    def __init__(self):
        self._n = 0

    def update(self, data):
        self._n = (self._n + sum(data)) % 65536

    def hexdigest(self):
        return f"{self._n:04x}"


class TestHashFilesPublicAPI:
    """
    hash_files is the public, factories-based entry point external consumers
    (e.g. triplecheck) build on. These tests lock in that contract:

      * factories are arbitrary Hasher constructors - hashlib, xxhash, blake3
        or home-grown - NOT registry names, so a consumer's algorithms need no
        registration in this suite;
      * digests come back aligned to `factories`, one list per path, in input
        order, whether the controller runs sequentially or in parallel;
      * OSError from an unreadable file propagates to the iterator's consumer.
    """

    @staticmethod
    def _make_files(tmp_path, count):
        paths, sizes, blobs = [], [], []
        for i in range(count):
            f = tmp_path / f"f{i}.bin"
            blob = bytes([i]) * (1024 + i)
            f.write_bytes(blob)
            paths.append(str(f))
            sizes.append(len(blob))
            blobs.append(blob)
        return paths, sizes, blobs

    def test_arbitrary_factories_outside_registry(self, tmp_path):
        """
        sha256 has no registry entry and _ByteSum isn't even a real hash, yet
        both work as factories; each yielded list is aligned to `factories`.
        """
        paths, sizes, blobs = self._make_files(tmp_path, 4)
        results = list(core_hashing.hash_files(paths, sizes, [hashlib.sha256, _ByteSum]))
        for blob, (sha_digest, bytesum_digest) in zip(blobs, results, strict=True):
            assert sha_digest == hashlib.sha256(blob).hexdigest()
            ref = _ByteSum()
            ref.update(blob)
            assert bytesum_digest == ref.hexdigest()

    def test_parallel_branch_preserves_order_and_digests(self, tmp_path, monkeypatch):
        """
        Custom factories flow through the adaptive controller's parallel branch
        (forced via mocked bandwidths) with output identical to sequential.
        """
        paths, sizes, blobs = self._make_files(tmp_path, 8)
        monkeypatch.setattr(core_hashing, "_AUTO_MIN_BYTES", 0)
        monkeypatch.setattr(core_hashing, "_AUTO_WARMUP_MAX_SECONDS", 0.0)
        monkeypatch.setattr(core_hashing, "calibrate_hash_bandwidth", lambda factories: 1000)
        monkeypatch.setattr(core_hashing, "_warmup_seq_bw", lambda *_: 800)
        monkeypatch.setattr(core_hashing, "_probe_read_bw_multi", lambda lanes, n, **kw: 4000)
        monkeypatch.setattr(core_hashing.os, "cpu_count", lambda: 8)
        results = list(core_hashing.hash_files(paths, sizes, [hashlib.sha256]))
        assert results == [[hashlib.sha256(blob).hexdigest()] for blob in blobs]

    def test_on_progress_receives_every_byte(self, tmp_path):
        """The caller's on_progress is chained in: chunk counts sum to the total size."""
        paths, sizes, _blobs = self._make_files(tmp_path, 3)
        chunks = []
        list(core_hashing.hash_files(paths, sizes, [_ByteSum], on_progress=chunks.append))
        assert sum(chunks) == sum(sizes)

    def test_oserror_propagates_to_consumer(self, tmp_path):
        """An unreadable file raises at the consumer instead of being skipped."""
        paths, sizes, _blobs = self._make_files(tmp_path, 2)
        paths.insert(1, str(tmp_path / "missing.bin"))
        sizes.insert(1, 123)
        with pytest.raises(OSError, match=r"missing\.bin"):
            list(core_hashing.hash_files(paths, sizes, [_ByteSum]))
