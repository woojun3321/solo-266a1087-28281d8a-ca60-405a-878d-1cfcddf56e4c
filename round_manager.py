"""Parallel rehearsal round management.

The page allows two operators to run two rehearsal rounds at the same time.
Each round is fully isolated: it owns its own pair of TLS endpoints (one IPv6,
one IPv4), bound to ephemeral ports and configured with the profiles submitted
when the round started.  Changing a profile on the page therefore never
affects a round that is already running, and late events on a round's
endpoints can never be charged to another round.

Concurrency rules (see the task statement):

* at most two rounds run concurrently — a third submission is rejected at once
  with "busy";
* a slot frees immediately when its round finishes, times out, or cannot even
  start;
* the result returned for a round is immutable once the round finishes;
* every endpoint (listener + connection workers) is torn down when its round
  ends, so listener and worker thread counts do not grow with the number of
  rounds performed.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass, field

from certs import CertificateInfo, make_self_signed
from dialer import DialRound
from tls_endpoint import EndpointProfile, TLSEndpoint

# Round lifecycle states.
STARTING = "starting"
RUNNING = "running"
FINISHED = "finished"

MAX_PARALLEL_ROUNDS = 2
# Keep this many finished rounds around so a tab can still poll its result.
HISTORY_LIMIT = 20
# After a round finishes, give endpoint worker threads this long to flush any
# in-flight event before the endpoints are closed.  The frozen result never
# changes regardless of what arrives during this window.
TEARDOWN_GRACE = 0.15


class RoundBusyError(RuntimeError):
    """Raised when both parallel round slots are occupied."""


class RoundStartError(RuntimeError):
    """Raised when a round's endpoints cannot be built at all."""


def server_ssl_context(cert: CertificateInfo) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert.cert_path, cert.key_path)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def untrusted_ssl_context(cert: CertificateInfo) -> ssl.SSLContext:
    """A server context presenting a certificate the client cannot verify."""
    directory = f"{cert.directory}/untrusted"
    self_signed_cert, self_signed_key = make_self_signed(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(self_signed_cert, self_signed_key)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


@dataclass
class RoundRecord:
    """Everything the server knows about one rehearsal round."""

    round_id: str
    backup_delay: float
    total_deadline: float
    profiles: dict
    lock: threading.Lock = field(default_factory=threading.Lock)
    status: str = STARTING
    created_at: float = field(default_factory=time.monotonic)
    started_at: float | None = None
    finished_at: float | None = None
    error: str | None = None
    ipv6: TLSEndpoint | None = None
    ipv4: TLSEndpoint | None = None
    # Snapshots captured while the endpoints were alive.
    initial_endpoints: dict | None = None
    final_endpoints: dict | None = None
    # The immutable round result (dialer output).
    result: dict | None = None
    worker_thread: threading.Thread | None = None
    condition: threading.Condition | None = None

    def __post_init__(self) -> None:
        self.condition = threading.Condition(self.lock)

    def public_view(self) -> dict:
        """JSON-serialisable view of the record, safe at any lifecycle point."""
        with self.lock:
            live = {
                "ipv6": self.ipv6.snapshot() if self.ipv6 is not None else None,
                "ipv4": self.ipv4.snapshot() if self.ipv4 is not None else None,
            }
            return {
                "round_id": self.round_id,
                "status": self.status,
                "error": self.error,
                "submitted": {
                    "backup_delay": self.backup_delay,
                    "total_deadline": self.total_deadline,
                    "profiles": {
                        name: profile.describe()
                        for name, profile in self.profiles.items()
                    },
                },
                "initial_endpoints": self.initial_endpoints,
                "endpoints": self.final_endpoints or live,
                "live_endpoints": live,
                "result": self.result,
                "duration_ms": (
                    round((self.finished_at - self.started_at) * 1000, 1)
                    if self.finished_at is not None and self.started_at is not None
                    else None
                ),
            }


class RoundManager:
    """Owns the shared certificate material and the two round slots."""

    def __init__(
        self,
        cert: CertificateInfo,
        ipv6_host: str,
        ipv4_host: str,
        max_parallel: int = MAX_PARALLEL_ROUNDS,
    ) -> None:
        self.cert = cert
        self.ipv6_host = ipv6_host
        self.ipv4_host = ipv4_host
        self.max_parallel = max_parallel
        self.server_context = server_ssl_context(cert)
        self.untrusted_context = untrusted_ssl_context(cert)
        self._lock = threading.Lock()
        self._active: dict[str, RoundRecord] = {}
        self._finished: dict[str, RoundRecord] = {}
        self._workers: set[threading.Thread] = set()
        # Last profiles applied outside a round submission (kept for the
        # legacy /profiles endpoint); a round always carries its own copy.
        self.default_profiles = {
            "ipv6": EndpointProfile(),
            "ipv4": EndpointProfile(),
        }

    # -- slot management ---------------------------------------------------
    def capacity(self) -> dict:
        with self._lock:
            return {
                "max_parallel": self.max_parallel,
                "active_count": len(self._active),
                "active_round_ids": list(self._active),
                "finished_round_ids": list(self._finished),
            }

    def start_round(
        self,
        backup_delay: float,
        total_deadline: float,
        profiles: dict[str, EndpointProfile],
    ) -> RoundRecord:
        """Reserve a slot and launch a round, or reject immediately if busy."""
        round_id = uuid.uuid4().hex[:12]
        with self._lock:
            if len(self._active) >= self.max_parallel:
                raise RoundBusyError(
                    f"已有 {self.max_parallel} 轮试拉在进行，请等待其中一轮结束"
                )
            record = RoundRecord(
                round_id=round_id,
                backup_delay=backup_delay,
                total_deadline=total_deadline,
                profiles=dict(profiles),
            )
            self._active[round_id] = record

        try:
            self._build_endpoints(record)
        except Exception as exc:  # noqa: BLE001 - the slot must always free
            self._fail_start(record, f"无法启动本轮：{type(exc).__name__}: {exc}")
            raise RoundStartError(record.error or str(exc)) from exc

        worker = threading.Thread(
            target=self._run_worker,
            args=(record,),
            name=f"round-{round_id}-worker",
            daemon=True,
        )
        with record.lock:
            record.worker_thread = worker
            record.status = RUNNING
            record.started_at = time.monotonic()
        worker.start()
        with self._lock:
            self._workers.add(worker)
        return record

    def get_round(self, round_id: str) -> RoundRecord | None:
        with self._lock:
            return self._active.get(round_id) or self._finished.get(round_id)

    def wait_until_finished(self, record: RoundRecord, timeout: float | None = None) -> None:
        with record.condition:
            if record.status != FINISHED:
                record.condition.wait(timeout)

    def clear_finished(self) -> int:
        """Drop retained finished-round records (active rounds are untouched)."""
        with self._lock:
            count = len(self._finished)
            self._finished.clear()
            return count

    def active_thread_count(self) -> int:
        """Live threads still owned by active rounds (diagnostics/tests)."""
        with self._lock:
            records = list(self._active.values())
        total = 0
        for record in records:
            with record.lock:
                for endpoint in (record.ipv6, record.ipv4):
                    if endpoint is not None:
                        total += endpoint.live_thread_count()
        return total

    # -- internals ---------------------------------------------------------
    def _build_endpoints(self, record: RoundRecord) -> None:
        # Port 0: every round gets its own ephemeral listener ports, so the
        # two concurrent rounds never share a socket or a profile.
        ipv6 = TLSEndpoint(
            name="ipv6",
            family=socket.AF_INET6,
            host=self.ipv6_host,
            port=0,
            ssl_context=self.server_context,
            untrusted_ssl_context=self.untrusted_context,
            profile=record.profiles["ipv6"],
            thread_prefix=f"round-{record.round_id}-ipv6",
        )
        ipv4 = TLSEndpoint(
            name="ipv4",
            family=socket.AF_INET,
            host=self.ipv4_host,
            port=0,
            ssl_context=self.server_context,
            untrusted_ssl_context=self.untrusted_context,
            profile=record.profiles["ipv4"],
            thread_prefix=f"round-{record.round_id}-ipv4",
        )
        with record.lock:
            record.ipv6 = ipv6
            record.ipv4 = ipv4
        ipv6.start()
        ipv4.start()
        # Let the accept loops bind before the dialer connects.  A refused
        # family (no IPv6 available) simply stays unbound; the dialer then
        # observes the TCP refusal and the round falls back to IPv4.
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            v6_ready = ipv6.snapshot()["listening"] or ipv6.snapshot()["bind_error"]
            v4_ready = ipv4.snapshot()["listening"] or ipv4.snapshot()["bind_error"]
            if v6_ready and v4_ready:
                break
            time.sleep(0.01)
        with record.lock:
            record.initial_endpoints = {
                "ipv6": ipv6.snapshot(),
                "ipv4": ipv4.snapshot(),
            }

    def _fail_start(self, record: RoundRecord, message: str) -> None:
        self._teardown_endpoints(record)
        with record.condition:
            record.status = FINISHED
            record.error = message
            record.finished_at = time.monotonic()
            record.condition.notify_all()
        self._release_slot(record)

    def _run_worker(self, record: RoundRecord) -> None:
        try:
            with record.lock:
                ipv6 = record.ipv6
                ipv4 = record.ipv4
            dial_round = DialRound(
                ipv6_target=ipv6.address,
                ipv4_target=ipv4.address,
                ca_file=self.cert.ca_path,
                backup_delay=record.backup_delay,
                total_deadline=record.total_deadline,
                on_dial=self._dial_recorder(ipv6, ipv4),
            )
            result = dial_round.run().as_dict()
            # Let the endpoint workers flush the last server-side events so
            # the final snapshot counts every GET the endpoints really got.
            time.sleep(TEARDOWN_GRACE)
            with record.condition:
                record.result = result
                record.final_endpoints = {
                    "ipv6": ipv6.snapshot(),
                    "ipv4": ipv4.snapshot(),
                }
        except Exception as exc:  # noqa: BLE001 - report instead of killing the slot
            with record.condition:
                record.error = f"本轮异常结束：{type(exc).__name__}: {exc}"
        finally:
            self._teardown_endpoints(record)
            with record.condition:
                record.status = FINISHED
                record.finished_at = time.monotonic()
                record.condition.notify_all()
            self._release_slot(record)

    def _teardown_endpoints(self, record: RoundRecord) -> None:
        with record.lock:
            endpoints = (record.ipv6, record.ipv4)
        for endpoint in endpoints:
            if endpoint is not None:
                endpoint.stop()

    def _release_slot(self, record: RoundRecord) -> None:
        with self._lock:
            self._active.pop(record.round_id, None)
            self._finished[record.round_id] = record
            # Bound the retained history; a round that dropped out is reported
            # as "unknown" by the polling endpoint.
            if len(self._finished) > HISTORY_LIMIT:
                for old_id in list(self._finished)[:-HISTORY_LIMIT]:
                    self._finished.pop(old_id, None)
            self._workers = {
                thread for thread in self._workers if thread.is_alive()
            }

    @staticmethod
    def _dial_recorder(ipv6: TLSEndpoint, ipv4: TLSEndpoint):
        def record(family: str) -> None:
            (ipv6 if family == "ipv6" else ipv4).note_dial()

        return record
