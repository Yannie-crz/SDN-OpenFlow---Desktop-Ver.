"""
Proof of Concept (PoC) One-Click Launcher
Proponent: Edrei Josh Cruz (BSIS IV-A, CHMSU)
Course: MANACQ 413 - Capstone / Systems Acquisition
Project: OpenFlow-Compatible SDN Controller with Linear Programming Bandwidth Allocation
"""

import os
import sys
import time
import webbrowser
import socket

# Ensure paths are set
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

def free_port_if_stale(port):
    """Terminates any stale local python server holding `port` or running `run_poc.py` so port 5050 always runs fresh code."""
    try:
        import psutil
        my_pid = os.getpid()
        killed_pids = set()

        # 1. Check by process command line (works without admin elevation on Windows)
        for p in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                pid = p.info.get("pid")
                if not pid or pid == my_pid or pid in killed_pids:
                    continue
                pname = (p.info.get("name") or "").lower()
                if "python" not in pname:
                    continue
                cmd_str = " ".join(p.info.get("cmdline") or []).lower()
                if "run_poc.py" in cmd_str or "sdn_poc" in cmd_str:
                    print(f"      [Cleanup] Stopping previous PoC server process (PID {pid})...", flush=True)
                    p.terminate()
                    killed_pids.add(pid)
            except Exception:
                pass

        # 2. Check by bound socket port
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.laddr and conn.laddr.port == port and conn.pid and conn.pid != my_pid and conn.pid not in killed_pids:
                    try:
                        proc = psutil.Process(conn.pid)
                        if "python" in proc.name().lower():
                            print(f"      [Cleanup] Stopping process on port {port} (PID {conn.pid})...", flush=True)
                            proc.terminate()
                            killed_pids.add(conn.pid)
                    except Exception:
                        pass
        except Exception:
            pass

        if killed_pids:
            time.sleep(0.5)
            # Force-kill any stubborn old PoC process still blocked in kernel WinDivertRecv()
            for pid in killed_pids:
                try:
                    proc = psutil.Process(pid)
                    if proc.is_running():
                        proc.kill()
                except Exception:
                    pass
            time.sleep(0.3)
    except Exception:
        pass

def check_port(port):
    for host in ('127.0.0.1', '0.0.0.0'):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            if host == '127.0.0.1' and s.connect_ex(('127.0.0.1', port)) == 0:
                return False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
            except OSError:
                return False
    return True

def main():
    print("=" * 80)
    print("  OPENFLOW 1.3 SDN CONTROLLER & LINEAR PROGRAMMING QOS ORCHESTRATOR")
    print("  Real-Time Network Traffic Monitor, Device Discovery & Bandwidth Shaper")
    print("=" * 80)
    print("\n[1/3] Verifying Python mathematical environment...")
    
    try:
        import scipy.optimize
        import numpy
        import flask
        print("      [OK] SciPy, NumPy, and Flask are ready.")
    except ImportError as e:
        print(f"      [ERROR] Missing required library: {e}")
        print("      Please run: pip install scipy numpy flask")
        sys.exit(1)

    port = 5050
    free_port_if_stale(port)
    time.sleep(0.2)
    if not check_port(port):
        free_port_if_stale(5051)
        port = 5051
        if not check_port(port):
            port = 5052

    url = f"http://127.0.0.1:{port}"
    print(f"\n[2/3] Launching Web NOC Telemetry Dashboard on {url}...")

    from sdn_poc.app import app

    # Wait until the server socket is actively accepting connections before opening browser
    def open_browser_when_ready():
        for _ in range(60):
            time.sleep(0.15)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                if s.connect_ex(('127.0.0.1', port)) == 0:
                    break
        print(f"[3/3] Opening your browser to {url}...", flush=True)
        webbrowser.open_new(url)

    from threading import Thread
    Thread(target=open_browser_when_ready, daemon=True).start()

    print("\n" + "-" * 80)
    print(f"   DASHBOARD READY: {url}")
    print("   WSGI Engine : Waitress Production Server (Multi-threaded, Zero-freeze)")
    print("   Press Ctrl+C in this terminal window to stop the server.")
    print("-" * 80 + "\n")
    try:
        from waitress import serve
        serve(app, host="0.0.0.0", port=port, threads=8, channel_timeout=30)
    except Exception as e:
        print(f"   [Notice] Falling back to Flask built-in server: {e}")
        app.run(host="0.0.0.0", port=port, debug=False, threaded=True)

if __name__ == "__main__":
    main()
