"""
Persistent Controller State Store (JSON)
Saves and restores custom device labels, per-device QoS policies,
active forwarding mode, and uplink capacity across restarts.
"""

import json
import os
import threading
from typing import Any, Dict

DEFAULT_STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "controller_state.json")


class ControllerStateStore:
    """Thread-safe JSON persistence for controller configuration and per-device overrides."""

    def __init__(self, path: str = DEFAULT_STATE_PATH):
        self.path = path
        self._lock = threading.Lock()
        self._state: Dict[str, Any] = self._load()

    def _default_state(self) -> Dict[str, Any]:
        return {
            "mode": "SDN_LP",
            "link_capacity_mbps": 10.0,
            "custom_device_labels": {},
            "device_policies": {},
            "device_rate_caps": {},
            "lp_policy": {},
        }

    def _load(self) -> Dict[str, Any]:
        base = self._default_state()
        if not os.path.exists(self.path):
            return base
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                if data.get("mode") in ("SDN_LP", "TRADITIONAL_FIFO"):
                    base["mode"] = data["mode"]
                if isinstance(data.get("link_capacity_mbps"), (int, float)) and data["link_capacity_mbps"] >= 1.0:
                    base["link_capacity_mbps"] = float(data["link_capacity_mbps"])
                if isinstance(data.get("custom_device_labels"), dict):
                    base["custom_device_labels"] = {
                        str(k): str(v) for k, v in data["custom_device_labels"].items() if k and v
                    }
                if isinstance(data.get("device_policies"), dict):
                    valid = {"f_lms", "f_video", "f_admin", "f_stream", "f_bulk", "BLOCK"}
                    base["device_policies"] = {
                        str(k): str(v) for k, v in data["device_policies"].items() if k and v in valid
                    }
                if isinstance(data.get("device_rate_caps"), dict):
                    parsed_caps = {}
                    for k, v in data["device_rate_caps"].items():
                        try:
                            fv = float(v)
                            if k and fv > 0:
                                parsed_caps[str(k)] = round(fv, 2)
                        except (TypeError, ValueError):
                            pass
                    base["device_rate_caps"] = parsed_caps
                if isinstance(data.get("lp_policy"), dict):
                    base["lp_policy"] = {
                        str(k): v for k, v in data["lp_policy"].items() if isinstance(v, dict)
                    }
        except Exception:
            pass
        return base

    def _save_locked(self):
        tmp_path = f"{self.path}.tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self._state, f, indent=2, sort_keys=True)
            os.replace(tmp_path, self.path)
        except Exception:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass

    def get_all(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "mode": self._state["mode"],
                "link_capacity_mbps": self._state["link_capacity_mbps"],
                "custom_device_labels": dict(self._state["custom_device_labels"]),
                "device_policies": dict(self._state["device_policies"]),
                "device_rate_caps": dict(self._state["device_rate_caps"]),
                "lp_policy": dict(self._state["lp_policy"]),
            }

    def update(self, **kwargs):
        with self._lock:
            changed = False
            for k, v in kwargs.items():
                if k in self._state and self._state[k] != v:
                    self._state[k] = v
                    changed = True
            if changed:
                self._save_locked()
