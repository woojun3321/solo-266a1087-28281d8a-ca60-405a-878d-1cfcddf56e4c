"""Artifact-site IPv6 cutover rehearsal page.

The operator opens the page, sets per-endpoint behaviour for two local TLS
endpoints (one IPv6, one IPv4), runs a round and sees what each connection
did and how many download requests each endpoint actually received.

Up to two rounds can run at the same time, each with its own endpoint pair
and its own submitted configuration.  See ``round_manager.py`` for the
concurrency rules.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from flask import Flask, jsonify, render_template, request

from certs import ensure_certificates
from round_manager import (
    RoundBusyError,
    RoundManager,
    RoundStartError,
)
from tls_endpoint import EndpointProfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_INSTANCE = os.path.join(BASE_DIR, "instance")


def default_settings() -> dict:
    """Settings that can be overridden through the environment."""
    return {
        "ipv6_host": os.environ.get("REHEARSAL_IPV6_HOST", "::1"),
        "ipv4_host": os.environ.get("REHEARSAL_IPV4_HOST", "127.0.0.1"),
        "backup_delay": float(os.environ.get("REHEARSAL_BACKUP_DELAY", "0.30")),
        "total_deadline": float(os.environ.get("REHEARSAL_TOTAL_DEADLINE", "3.0")),
        "instance_dir": os.environ.get("REHEARSAL_INSTANCE_DIR", DEFAULT_INSTANCE),
        "host": os.environ.get("REHEARSAL_HOST", "127.0.0.1"),
        "port": int(os.environ.get("REHEARSAL_PORT", "5000")),
    }


@dataclass
class RehearsalState:
    cert_info: dict
    manager: RoundManager


def _parse_round_payload(payload: dict, settings: dict) -> tuple[float, float, dict]:
    backup_delay = float(payload.get("backup_delay", settings["backup_delay"]))
    total_deadline = float(payload.get("total_deadline", settings["total_deadline"]))
    if backup_delay < 0 or total_deadline <= 0:
        raise ValueError("候补等待不能为负，总连接时限必须大于 0")
    profiles = {
        name: EndpointProfile.from_dict(payload[name])
        for name in ("ipv6", "ipv4")
        if name in payload
    }
    return backup_delay, total_deadline, profiles


def create_app(settings: dict | None = None) -> Flask:
    settings = {**default_settings(), **(settings or {})}
    app = Flask(__name__)
    app.config["SETTINGS"] = settings

    cert = ensure_certificates(os.path.join(settings["instance_dir"], "certs"))
    cert_info = cert.as_dict()
    manager = RoundManager(
        cert=cert,
        ipv6_host=settings["ipv6_host"],
        ipv4_host=settings["ipv4_host"],
    )
    state = RehearsalState(cert_info=cert_info, manager=manager)
    app.extensions["rehearsal"] = state
    app.config["CERT_INFO"] = cert_info

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            settings=settings,
            cert=cert_info,
            capacity=manager.capacity(),
        )

    @app.get("/state")
    def get_state():
        return jsonify(
            {
                "capacity": manager.capacity(),
                "cert": cert_info,
                "active_thread_count": manager.active_thread_count(),
            }
        )

    @app.post("/profiles")
    def set_profiles():
        payload = request.get_json(silent=True) or {}
        try:
            profiles = {
                name: EndpointProfile.from_dict(payload[name])
                for name in ("ipv6", "ipv4")
                if name in payload
            }
        except (TypeError, ValueError) as exc:
            return jsonify({"ok": False, "error": f"invalid endpoint profile: {exc}"}), 400
        # Only the defaults used by the form are stored; running rounds keep
        # the profiles they were submitted with and are never touched here.
        for name, profile in profiles.items():
            manager.default_profiles[name] = profile
        return jsonify(
            {
                "ok": True,
                "profiles": {
                    name: manager.default_profiles[name].describe()
                    for name in ("ipv6", "ipv4")
                },
            }
        )

    @app.post("/reset")
    def reset():
        removed = manager.clear_finished()
        return jsonify(
            {
                "ok": True,
                "removed_finished_rounds": removed,
                "capacity": manager.capacity(),
            }
        )

    @app.post("/run")
    def run_round():
        payload = request.get_json(silent=True) or {}
        try:
            backup_delay, total_deadline, submitted = _parse_round_payload(
                payload, settings
            )
        except (TypeError, ValueError) as exc:
            return jsonify({"ok": False, "error": f"参数无效：{exc}"}), 400

        # Each round dials with the exact configuration submitted with it:
        # missing families fall back to the page's current defaults.
        profiles = {
            name: submitted.get(name, manager.default_profiles[name])
            for name in ("ipv6", "ipv4")
        }
        try:
            record = manager.start_round(backup_delay, total_deadline, profiles)
        except RoundBusyError as exc:
            return jsonify({"ok": False, "error": str(exc), "busy": True}), 409
        except RoundStartError as exc:
            # The slot was freed immediately; tell the caller why nothing ran.
            return jsonify({"ok": False, "error": str(exc)}), 503
        return jsonify({"ok": True, "round": record.public_view()}), 202

    @app.get("/rounds/<round_id>")
    def get_round(round_id: str):
        record = manager.get_round(round_id)
        if record is None:
            return jsonify({"ok": False, "error": "round not found"}), 404
        return jsonify({"ok": True, "round": record.public_view()})

    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True, "cert": cert_info, "capacity": manager.capacity()})

    return app


def main() -> None:
    settings = default_settings()
    app = create_app(settings)
    print(f"Rehearsal page: http://{settings['host']}:{settings['port']}/")
    print("每轮使用独立的临时端口，实际拨号端口显示在各轮卡片上。")
    app.run(host=settings["host"], port=settings["port"], threaded=True)


if __name__ == "__main__":
    main()
