"""Thread-safe Unix Domain Socket JSON-line IPC client for watchdogd."""

from __future__ import annotations

import collections
import json
import socket
import threading
import time
from typing import Any, Callable, Optional

from gi.repository import GLib


class WatchDogClient:
    """Connects to watchdogd over a Unix socket and dispatches batched events on the GLib main loop."""

    def __init__(
        self,
        socket_path: str,
        on_message: Callable[[dict[str, Any]], None],
        on_connection_changed: Callable[[bool, str], None],
    ) -> None:
        self.socket_path = socket_path
        self._on_message = on_message
        self._on_connection_changed = on_connection_changed
        self._sock: Optional[socket.socket] = None
        self._write_lock = threading.Lock()
        self._queue_lock = threading.Lock()
        self._msg_queue: collections.deque[dict[str, Any]] = collections.deque(maxlen=400)
        self._drain_timer_id: Optional[int] = None
        self._stop_event = threading.Event()
        self._connected = False
        self._thread: Optional[threading.Thread] = None

    @property
    def connected(self) -> bool:
        return self._connected

    def start(self) -> None:
        if self._drain_timer_id is None:
            self._drain_timer_id = GLib.timeout_add(60, self._drain_queue_on_main_loop)
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="watchdog-ipc", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._close_socket()
        if self._drain_timer_id is not None:
            try:
                GLib.source_remove(self._drain_timer_id)
            except Exception:
                pass
            self._drain_timer_id = None

    def _drain_queue_on_main_loop(self) -> bool:
        """Drain queued IPC messages in bounded batches so GTK4 never freezes under packet bursts."""
        batch: list[dict[str, Any]] = []
        latest_state: Optional[dict[str, Any]] = None
        with self._queue_lock:
            for _ in range(30):
                if not self._msg_queue:
                    break
                msg = self._msg_queue.popleft()
                if msg.get("type") == "state_update":
                    # Coalesce multiple state updates into the newest one
                    latest_state = msg
                else:
                    batch.append(msg)
        for msg in batch:
            try:
                self._on_message(msg)
            except Exception:
                pass
        if latest_state is not None:
            try:
                self._on_message(latest_state)
            except Exception:
                pass
        return True

    def switch_socket(self, new_socket_path: str) -> None:
        """Switch to a different daemon Unix socket (e.g., Simulation -> Live NFQUEUE)."""
        self.stop()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self.socket_path = new_socket_path
        self._connected = False
        self.start()

    def _close_socket(self) -> None:
        with self._write_lock:
            if self._sock is not None:
                try:
                    self._sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None

    def _set_connected(self, state: bool, reason: str = "") -> None:
        if self._connected != state or reason:
            self._connected = state
            GLib.idle_add(self._on_connection_changed, state, reason)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(3.0)
                sock.connect(self.socket_path)
                sock.settimeout(1.0)
                with self._write_lock:
                    self._sock = sock
                self._set_connected(True, f"Terhubung ke {self.socket_path}")

                buf = b""
                while not self._stop_event.is_set():
                    try:
                        chunk = sock.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            text = line.decode("utf-8", errors="replace").strip()
                            if not text:
                                continue
                            try:
                                msg = json.loads(text)
                                mtype = msg.get("type")
                                # Deliver urgent prompts immediately; batch high-frequency traffic events
                                if mtype in ("prompt_request", "prompt_resolved", "prompt_timer_updated"):
                                    GLib.idle_add(self._on_message, msg)
                                else:
                                    with self._queue_lock:
                                        self._msg_queue.append(msg)
                            except json.JSONDecodeError:
                                continue
                    except socket.timeout:
                        continue
                    except OSError:
                        break
            except OSError as exc:
                self._set_connected(False, f"Menunggu daemon ({exc.strerror or exc})")
            finally:
                self._close_socket()
                if self._connected:
                    self._set_connected(False, "Koneksi ke daemon terputus")

            # Wait before reconnecting
            for _ in range(15):
                if self._stop_event.is_set():
                    break
                time.sleep(0.1)

    def send(self, payload: dict[str, Any]) -> bool:
        data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        with self._write_lock:
            if self._sock is None:
                return False
            try:
                self._sock.sendall(data)
                return True
            except OSError:
                return False

    # --- High-level API helpers ---

    def get_state(self) -> bool:
        return self.send({"type": "get_state"})

    def set_mode(self, mode: str) -> bool:
        return self.send({"type": "set_mode", "mode": mode})

    def update_config(self, config: dict[str, Any]) -> bool:
        return self.send({"type": "update_config", "config": config})

    def submit_decision(
        self,
        prompt_id: str,
        action: str,
        duration: str,
        scope: str,
        direction: Optional[str] = None,
        custom_rule_name: Optional[str] = None,
    ) -> bool:
        decision: dict[str, Any] = {
            "prompt_id": prompt_id,
            "action": action,
            "duration": duration,
            "scope": scope,
        }
        if direction:
            decision["direction"] = direction
        if custom_rule_name:
            decision["custom_rule_name"] = custom_rule_name
        return self.send({"type": "submit_decision", "decision": decision})

    def extend_prompt(self, prompt_id: str, secs: int) -> bool:
        return self.send({"type": "extend_prompt", "prompt_id": prompt_id, "secs": secs})

    def pause_prompt(self, prompt_id: str, paused: bool) -> bool:
        return self.send({"type": "pause_prompt", "prompt_id": prompt_id, "paused": paused})

    def get_rules(self) -> bool:
        return self.send({"type": "get_rules"})

    def upsert_rule(self, rule: dict[str, Any]) -> bool:
        return self.send({"type": "upsert_rule", "rule": rule})

    def delete_rule(self, rule_id: str) -> bool:
        return self.send({"type": "delete_rule", "rule_id": rule_id})

    def toggle_rule(self, rule_id: str, enabled: bool) -> bool:
        return self.send({"type": "toggle_rule", "rule_id": rule_id, "enabled": enabled})

    def get_events(
        self,
        limit: int = 250,
        search: Optional[str] = None,
        verdict: Optional[str] = None,
        direction: Optional[str] = None,
    ) -> bool:
        payload: dict[str, Any] = {"type": "get_events", "limit": limit}
        if search:
            payload["search"] = search
        if verdict:
            payload["verdict"] = verdict
        if direction:
            payload["direction"] = direction
        return self.send(payload)

    def clear_events(self) -> bool:
        return self.send({"type": "clear_events"})

    def get_app_summary(self) -> bool:
        return self.send({"type": "get_app_summary"})

    def sync_threat_feeds(self) -> bool:
        return self.send({"type": "sync_threat_feeds"})

    def analyze_event_with_ai(self, event: dict[str, Any], force_refresh: bool = False) -> bool:
        return self.send(
            {
                "type": "analyze_event_with_ai",
                "event": event,
                "force_refresh": force_refresh,
            }
        )

    def simulate_event(self, scenario: str = "suspicious") -> bool:
        return self.send({"type": "simulate_event", "scenario": scenario})
