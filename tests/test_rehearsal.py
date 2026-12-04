"""End-to-end tests for the dual-stack rehearsal.

These tests use real sockets on loopback (``::1`` and ``127.0.0.1``) and real
TLS handshakes, so they exercise the same code path the page does.

The first block tests the dialer rules directly.  The second block tests the
parallel :class:`~round_manager.RoundManager` (two slots, busy rejection,
per-round configuration, frozen results, no thread accumulation).  The last
block exercises the Flask API used by the page.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time

import pytest

from app import create_app
from certs import ensure_certificates
from dialer import DialRound, HANDSHAKE_FAILED, WINNER_IPV4, WINNER_IPV6, NO_CONNECTION
from round_manager import RoundBusyError, RoundManager
from tls_endpoint import EndpointProfile, TLSEndpoint


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    return ensure_certificates(str(tmp_path_factory.mktemp("certs")))


@pytest.fixture
def endpoints(certs):
    from certs import make_self_signed

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certs.cert_path, certs.key_path)
    untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    untrusted_cert, untrusted_key = make_self_signed(
        f"{certs.directory}/test-untrusted"
    )
    untrusted.load_cert_chain(untrusted_cert, untrusted_key)
    ipv6 = TLSEndpoint("ipv6", socket.AF_INET6, "::1", 0, server_context, untrusted)
    ipv4 = TLSEndpoint("ipv4", socket.AF_INET, "127.0.0.1", 0, server_context, untrusted)
    ipv6.start()
    ipv4.start()
    try:
        yield ipv6, ipv4
    finally:
        ipv6.stop()
        ipv4.stop()


def run_round(ipv6, ipv4, certs, *, backup=0.2, deadline=1.5, profiles=None):
    profiles = profiles or {}
    # Always apply both profiles (defaulting to normal behaviour) so one test
    # cannot inherit another test's endpoint settings.
    ipv6.apply_profile(EndpointProfile.from_dict(profiles.get("ipv6", {})))
    ipv4.apply_profile(EndpointProfile.from_dict(profiles.get("ipv4", {})))
    ipv6.reset_counters()
    ipv4.reset_counters()
    round_ = DialRound(
        ipv6.address,
        ipv4.address,
        certs.ca_path,
        backup,
        deadline,
        on_dial=lambda family: (ipv6 if family == "ipv6" else ipv4).note_dial(),
    )
    result = round_.run().as_dict()
    # Let endpoint worker threads settle before reading counters.
    time.sleep(0.05)
    return result, ipv6.snapshot(), ipv4.snapshot()


# ---------------------------------------------------------------------------
# Dialer rules (uncharmed by the parallel-round refactor).
# ---------------------------------------------------------------------------
def test_ipv6_wins_without_dialing_ipv4(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(ipv6, ipv4, certs)

    assert result["verdict"] == WINNER_IPV6
    assert result["request_sent"] is True
    assert v6["requests"] == 1 and v4["requests"] == 0
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 0
    assert result["attempts"][1]["verdict"] == "not_dialed"
    assert v6["connections"][0]["requests"] == 1


def test_handshake_failure_dials_ipv4_immediately(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=10.0, profiles={"ipv6": {"fail_handshake": True}}
    )

    assert result["verdict"] == WINNER_IPV4
    # The IPv4 dial must not wait for the 10s backup timer.
    assert result["duration_ms"] < 1000
    assert result["attempts"][1]["trigger"] == "ipv6_handshake_failed"
    assert v6["requests"] == 0 and v4["requests"] == 1
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 1


def test_certificate_failure_counts_as_failure(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=10.0, profiles={"ipv6": {"bad_certificate": True}}
    )

    assert result["verdict"] == WINNER_IPV4
    assert result["attempts"][0]["verdict"] == "cert_failed"
    assert result["attempts"][0]["cert_errors"]
    assert v6["requests"] == 0 and v4["requests"] == 1


def test_backup_dial_runs_in_parallel_and_loser_is_closed(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.15,
        profiles={"ipv6": {"handshake_delay": 0.8}},
    )

    assert result["verdict"] == WINNER_IPV4
    assert result["attempts"][0]["verdict"] == "abandoned"
    assert result["attempts"][1]["trigger"] == "backup_delay"
    assert v6["requests"] == 0 and v4["requests"] == 1
    # The losing IPv6 connection reached the endpoint but never the app layer.
    assert v6["connections_accepted"] == 1
    assert v6["connections"][0]["requests"] == 0


def test_ipv6_can_win_after_backup_dial_started(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.1,
        profiles={
            "ipv6": {"handshake_delay": 0.45},
            "ipv4": {"handshake_delay": 0.9},
        },
    )

    assert result["verdict"] == WINNER_IPV6
    assert result["attempts"][1]["scheduled"] is True
    assert v6["requests"] == 1 and v4["requests"] == 0


def test_deadline_closes_both_and_sends_no_request(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.15, deadline=0.5,
        profiles={"ipv6": {"handshake_delay": 3}, "ipv4": {"handshake_delay": 3}},
    )

    assert result["verdict"] == NO_CONNECTION
    assert result["request_sent"] is False
    assert 450 <= result["duration_ms"] < 1200
    assert result["attempts"][0]["verdict"] == "timeout"
    assert result["attempts"][1]["verdict"] == "timeout"
    assert v6["requests"] == 0 and v4["requests"] == 0


def test_at_most_one_ipv4_dial_per_round(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.05, deadline=0.5,
        profiles={"ipv6": {"handshake_delay": 3}, "ipv4": {"handshake_delay": 3}},
    )
    assert v6["dials_issued"] == 1
    assert v4["dials_issued"] == 1
    assert len(v6["connections"]) == 1
    assert len(v4["connections"]) == 1


def test_both_failing_makes_no_request_and_only_one_dial_each(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.2,
        profiles={"ipv6": {"fail_handshake": True}, "ipv4": {"fail_handshake": True}},
    )
    assert result["verdict"] == NO_CONNECTION
    assert v6["requests"] == 0 and v4["requests"] == 0
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 1
    # Handshake failure is reported distinctly from a TCP failure.
    assert result["attempts"][0]["verdict"] == HANDSHAKE_FAILED


def test_refusing_connections_fails_fast(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=10.0,
        profiles={"ipv6": {"refuse_connections": True}},
    )
    assert result["verdict"] == WINNER_IPV4
    assert result["attempts"][0]["verdict"] == "dial_failed"
    assert result["duration_ms"] < 1000
    assert v4["requests"] == 1


@pytest.mark.parametrize("_iteration", range(6))
def test_simultaneous_dials_send_exactly_one_request(endpoints, certs, _iteration):
    """Both dials complete their handshake at nearly the same moment."""
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.0, deadline=1.5,
        profiles={"ipv6": {"handshake_delay": 0.03}, "ipv4": {"handshake_delay": 0.03}},
    )
    assert result["request_sent"] is True
    assert result["verdict"] in (WINNER_IPV6, WINNER_IPV4)
    assert v6["requests"] + v4["requests"] == 1
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 1


def test_ipv4_failure_does_not_abort_ongoing_ipv6(endpoints, certs):
    """IPv4 exhausting first must not end the round while IPv6 can still win."""
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.15, deadline=2.0,
        profiles={"ipv6": {"handshake_delay": 0.6}, "ipv4": {"fail_handshake": True}},
    )
    assert result["verdict"] == WINNER_IPV6
    assert 550 <= result["duration_ms"] < 1500
    assert v6["requests"] == 1 and v4["requests"] == 0


def test_endpoint_stop_joins_its_threads(endpoints):
    ipv6, ipv4 = endpoints
    # Open some connections so connection worker threads exist.
    for endpoint in (ipv6, ipv4):
        sock = socket.socket(endpoint.family, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        sock.connect(endpoint.address)
        sock.close()
    time.sleep(0.1)
    assert ipv6.live_thread_count() >= 1
    ipv6.stop()
    ipv4.stop()
    assert ipv6.live_thread_count() == 0
    assert ipv4.live_thread_count() == 0


# ---------------------------------------------------------------------------
# Parallel RoundManager behaviour.
# ---------------------------------------------------------------------------
@pytest.fixture
def manager(certs):
    manager = RoundManager(cert=certs, ipv6_host="::1", ipv4_host="127.0.0.1")
    yield manager
    # Defensive cleanup if a test leaves rounds running.
    for record in list(manager._active.values()):
        record.ipv6.stop()
        record.ipv4.stop()


def normal_profiles():
    return {"ipv6": EndpointProfile(), "ipv4": EndpointProfile()}


def start(manager, **overrides):
    profiles = overrides.pop("profiles", None) or normal_profiles()
    return manager.start_round(
        overrides.get("backup_delay", 0.2),
        overrides.get("total_deadline", 2.0),
        profiles,
    )


def wait_finished(manager, record, timeout=5.0):
    manager.wait_until_finished(record, timeout)
    assert record.status == "finished"
    return record


def test_two_rounds_run_in_parallel_with_isolated_configuration(manager):
    # Round A refuses IPv6: that path must be rejected at the TCP stage.
    refusing = {
        "ipv6": EndpointProfile(refuse_connections=True),
        "ipv4": EndpointProfile(),
    }
    # Round B keeps both families healthy.  A long backup delay means its
    # IPv6 path wins unless the runtime is pathologically stalled.
    record_a = start(manager, profiles=refusing, backup_delay=10.0)
    record_b = start(manager, backup_delay=5.0, total_deadline=6.0)  # second slot

    assert manager.capacity()["active_count"] == 2
    wait_finished(manager, record_a)
    wait_finished(manager, record_b)

    view_a = record_a.public_view()
    view_b = record_b.public_view()

    # Round A: IPv6 refused at TCP, falls back to IPv4, still completes.
    assert view_a["result"]["verdict"] == WINNER_IPV4
    v6_attempt = view_a["result"]["attempts"][0]
    assert v6_attempt["verdict"] == "dial_failed"
    assert v6_attempt["connect_ms"] is not None
    assert view_a["endpoints"]["ipv6"]["listening"] is False
    assert view_a["endpoints"]["ipv6"]["requests"] == 0
    assert view_a["endpoints"]["ipv4"]["requests"] == 1

    # Round B: healthy IPv6 wins and completes the IPv6 handshake.
    assert view_b["result"]["verdict"] == WINNER_IPV6
    assert view_b["endpoints"]["ipv6"]["listening"] is True
    assert view_b["endpoints"]["ipv6"]["requests"] == 1
    assert view_b["endpoints"]["ipv4"]["requests"] == 0

    # Each round dialed its own independent endpoint pair (different bound
    # ports).  Round A's refused IPv6 endpoint never binds (port 0).
    port_a6 = view_a["initial_endpoints"]["ipv6"]["port"]
    port_b6 = view_b["initial_endpoints"]["ipv6"]["port"]
    port_a4 = view_a["initial_endpoints"]["ipv4"]["port"]
    port_b4 = view_b["initial_endpoints"]["ipv4"]["port"]
    assert port_a6 == 0 and view_a["initial_endpoints"]["ipv6"]["listening"] is False
    assert port_b6 > 0 and port_b6 != port_b4
    assert port_a4 > 0 and port_a4 != port_b4


def test_third_submission_is_rejected_while_two_rounds_run(manager):
    slow = {
        "ipv6": EndpointProfile(handshake_delay=1.5),
        "ipv4": EndpointProfile(handshake_delay=1.5),
    }
    first = start(manager, profiles=slow, backup_delay=0.1, total_deadline=3.0)
    second = start(manager, profiles=slow, backup_delay=0.1, total_deadline=3.0)
    with pytest.raises(RoundBusyError):
        start(manager)
    assert manager.capacity()["active_count"] == 2

    for record in (first, second):
        manager.wait_until_finished(record, 5.0)
    # Both slots free immediately: a new round is accepted at once.
    third = start(manager)
    wait_finished(manager, third)


def test_timeout_round_frees_slot_and_sends_no_request(manager):
    stuck = {
        "ipv6": EndpointProfile(handshake_delay=3.0),
        "ipv4": EndpointProfile(handshake_delay=3.0),
    }
    timed = start(manager, profiles=stuck, backup_delay=0.1, total_deadline=0.4)
    manager.wait_until_finished(timed, 3.0)
    assert timed.result["verdict"] == NO_CONNECTION
    assert timed.result["request_sent"] is False
    assert manager.capacity()["active_count"] == 0
    assert timed.final_endpoints["ipv6"]["requests"] == 0
    assert timed.final_endpoints["ipv4"]["requests"] == 0

    # Slot available again right away.
    follow_up = start(manager)
    wait_finished(manager, follow_up)
    assert follow_up.result["verdict"] == WINNER_IPV6


def test_finished_result_is_frozen_and_late_events_stay_with_their_round(manager):
    first = start(manager)
    wait_finished(manager, first)
    frozen_result = dict(first.result)
    frozen_endpoints = {
        name: dict(first.final_endpoints[name]) for name in ("ipv6", "ipv4")
    }

    # A later round must never touch the first round's endpoints or counters.
    second = start(
        manager,
        profiles={
            "ipv6": EndpointProfile(refuse_connections=True),
            "ipv4": EndpointProfile(),
        },
        backup_delay=10.0,
    )
    wait_finished(manager, second)

    assert first.result == frozen_result
    assert first.final_endpoints == frozen_endpoints
    # The late round's GET landed on its own IPv4 endpoint only.
    assert second.final_endpoints["ipv4"]["requests"] == 1
    assert first.final_endpoints["ipv4"]["requests"] == 0
    # The first round's endpoints are fully torn down.
    assert first.ipv6.live_thread_count() == 0
    assert first.ipv4.live_thread_count() == 0


def test_repeated_rounds_do_not_accumulate_threads(manager):
    baseline = threading.active_count()
    for _ in range(6):
        record = start(
            manager,
            profiles={
                "ipv6": EndpointProfile(handshake_delay=0.05),
                "ipv4": EndpointProfile(handshake_delay=0.05),
            },
            backup_delay=0.0,
        )
        wait_finished(manager, record)
        assert manager.capacity()["active_count"] == 0
        assert record.ipv6.live_thread_count() == 0
        assert record.ipv4.live_thread_count() == 0
    # Allow the daemon worker threads themselves to finish exiting.
    time.sleep(0.3)
    assert threading.active_count() <= baseline + 1


def test_each_round_uses_the_configuration_submitted_with_it(manager):
    delayed = start(
        manager,
        profiles={
            "ipv6": EndpointProfile(handshake_delay=0.6),
            "ipv4": EndpointProfile(),
        },
        backup_delay=0.1,
    )
    healthy = start(manager)
    wait_finished(manager, delayed)
    wait_finished(manager, healthy)

    # The delayed round loses IPv6 to the backup IPv4 dial; the healthy round
    # still wins on IPv6 despite running at the same time.
    assert delayed.result["verdict"] == WINNER_IPV4
    assert healthy.result["verdict"] == WINNER_IPV6


def test_round_that_cannot_start_frees_its_slot_immediately(manager, monkeypatch):
    import round_manager

    def boom(self):
        if self.family == socket.AF_INET6:
            raise RuntimeError("simulated endpoint build failure")
        return real_start(self)

    real_start = round_manager.TLSEndpoint.start
    monkeypatch.setattr(round_manager.TLSEndpoint, "start", boom)
    with pytest.raises(round_manager.RoundStartError):
        start(manager)
    # The rejected round must not occupy a slot.
    assert manager.capacity()["active_count"] == 0
    monkeypatch.undo()

    # A later round starts and completes normally.
    follow_up = start(manager)
    wait_finished(manager, follow_up)
    assert follow_up.result["verdict"] == WINNER_IPV6


# ---------------------------------------------------------------------------
# Flask API.
# ---------------------------------------------------------------------------
@pytest.fixture
def client(tmp_path):
    app = create_app({"instance_dir": str(tmp_path)})
    return app.test_client(), app


def test_page_renders(client):
    test_client, _ = client
    response = test_client.get("/")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "制品站 IPv6 开通演练" in body
    assert "最多同时进行两轮试拉" in body
    assert "IPv6" in body and "IPv4" in body


def test_run_endpoint_starts_an_async_round_and_poll_returns_result(client):
    test_client, _ = client
    response = test_client.post(
        "/run", json={"backup_delay": 0.2, "total_deadline": 1.5}
    )
    assert response.status_code == 202
    round_id = response.get_json()["round"]["round_id"]

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        data = test_client.get(f"/rounds/{round_id}").get_json()["round"]
        if data["status"] == "finished":
            break
        time.sleep(0.05)
    assert data["status"] == "finished"
    assert data["result"]["verdict"] == "ipv6"
    assert data["initial_endpoints"]["ipv6"]["port"] > 0
    assert data["endpoints"]["ipv6"]["requests"] == 1
    assert data["endpoints"]["ipv4"]["requests"] == 0


def test_run_endpoint_rejects_bad_timing(client):
    test_client, _ = client
    response = test_client.post("/run", json={"total_deadline": "soon"})
    assert response.status_code == 400
    response = test_client.post("/run", json={"backup_delay": -1})
    assert response.status_code == 400
    # A rejected round must not consume a slot.
    assert test_client.get("/state").get_json()["capacity"]["active_count"] == 0


def test_busy_response_when_two_rounds_are_active(client):
    test_client, _ = client
    slow = {
        "ipv6": {"handshake_delay": 2.0},
        "ipv4": {"handshake_delay": 2.0},
    }
    first = test_client.post(
        "/run", json={"backup_delay": 0.1, "total_deadline": 3.0, **slow}
    ).get_json()
    second = test_client.post(
        "/run", json={"backup_delay": 0.1, "total_deadline": 3.0, **slow}
    ).get_json()
    assert first["ok"] and second["ok"]

    busy = test_client.post("/run", json={"backup_delay": 0.2, "total_deadline": 1.5})
    assert busy.status_code == 409
    assert busy.get_json()["busy"] is True

    for round_id in (first["round"]["round_id"], second["round"]["round_id"]):
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            data = test_client.get(f"/rounds/{round_id}").get_json()["round"]
            if data["status"] == "finished":
                break
            time.sleep(0.05)
        assert data["status"] == "finished"

    # Slot released: another round starts immediately.
    assert test_client.post(
        "/run", json={"backup_delay": 0.2, "total_deadline": 1.5}
    ).status_code == 202


def test_unknown_round_returns_404(client):
    test_client, _ = client
    response = test_client.get("/rounds/does-not-exist")
    assert response.status_code == 404


def test_unstartable_round_returns_503_and_keeps_slot_free(client, monkeypatch):
    import round_manager

    test_client, app = client
    manager = app.extensions["rehearsal"].manager

    def boom(*args, **kwargs):
        raise round_manager.RoundStartError("simulated unavailable endpoint")

    monkeypatch.setattr(manager, "start_round", boom)
    response = test_client.post("/run", json={"backup_delay": 0.2, "total_deadline": 1.5})
    assert response.status_code == 503
    assert test_client.get("/state").get_json()["capacity"]["active_count"] == 0


def test_reset_clears_finished_rounds(client):
    test_client, _ = client
    started = test_client.post(
        "/run", json={"backup_delay": 0.2, "total_deadline": 1.5}
    ).get_json()
    round_id = started["round"]["round_id"]
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        data = test_client.get(f"/rounds/{round_id}").get_json()["round"]
        if data["status"] == "finished":
            break
        time.sleep(0.05)
    reset = test_client.post("/reset").get_json()
    assert reset["removed_finished_rounds"] == 1
    assert test_client.get(f"/rounds/{round_id}").status_code == 404


def test_invalid_profile_is_rejected(client):
    test_client, _ = client
    response = test_client.post("/profiles", json={"ipv6": {"handshake_delay": "slow"}})
    assert response.status_code == 400
    assert "profile" in response.get_json()["error"]


def test_unknown_profile_keys_are_ignored(client):
    test_client, _ = client
    response = test_client.post("/profiles", json={"ipv6": {"unknown": 1}})
    assert response.status_code == 200
    assert response.get_json()["profiles"]["ipv6"]["handshake_delay"] == 0.0


def test_parallel_rounds_with_opposing_ipv6_settings(client):
    """The headline scenario: one tab refuses IPv6, the other keeps it healthy."""
    test_client, _ = client
    refusing = test_client.post(
        "/run",
        json={
            "backup_delay": 10.0,
            "total_deadline": 2.0,
            "ipv6": {"refuse_connections": True},
            "ipv4": {},
        },
    ).get_json()
    healthy = test_client.post(
        "/run",
        json={"backup_delay": 5.0, "total_deadline": 6.0, "ipv6": {}, "ipv4": {}},
    ).get_json()

    views = {}
    for tag, payload in (("refusing", refusing), ("healthy", healthy)):
        round_id = payload["round"]["round_id"]
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            data = test_client.get(f"/rounds/{round_id}").get_json()["round"]
            if data["status"] == "finished":
                views[tag] = data
                break
            time.sleep(0.05)

    assert views["refusing"]["result"]["attempts"][0]["verdict"] == "dial_failed"
    assert views["refusing"]["result"]["verdict"] == "ipv4"
    # The healthy round completes a real IPv6 TLS handshake and wins.
    assert views["healthy"]["result"]["verdict"] == "ipv6"
    healthy_v6 = views["healthy"]["result"]["attempts"][0]
    assert healthy_v6["verdict"] == "won"
    assert healthy_v6["handshake_ms"] is not None
    # The healthy IPv6 endpoint bound a real port; the refused one did not.
    assert views["healthy"]["initial_endpoints"]["ipv6"]["port"] > 0
    assert views["refusing"]["initial_endpoints"]["ipv6"]["listening"] is False
