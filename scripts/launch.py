"""
Start both SecureExam services and keep them running until Ctrl-C.

Used by run_demo.sh (Linux/macOS) and run_demo.ps1 / run_demo.bat (Windows), and
can be run directly:  python scripts/launch.py
Checks that both ports are free, waits until both services answer, opens the
browser where there is a desktop, and always stops both services on exit.
Messages are plain ASCII so they print on any Windows console.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # loopback: no proxy


def port_busy(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def healthy(port: int, service: str) -> bool:
    try:
        with _DIRECT.open(f"http://127.0.0.1:{port}/health", timeout=1) as r:
            return json.load(r).get("service") == service
    except (OSError, ValueError):
        return False


def stop(procs) -> None:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()


def main() -> int:
    storage_port = int(os.environ.get("SECUREEXAM_STORAGE_PORT", "5002"))
    client_port = int(os.environ.get("SECUREEXAM_CLIENT_PORT", "5001"))
    env = dict(os.environ,
               SECUREEXAM_STORAGE_PORT=str(storage_port),
               SECUREEXAM_CLIENT_PORT=str(client_port),
               SECUREEXAM_STORAGE_URL=f"http://127.0.0.1:{storage_port}",
               PYTHONUNBUFFERED="1")
    env.setdefault("SECUREEXAM_QUIET", "1")
    for port, name in ((storage_port, "SECUREEXAM_STORAGE_PORT"), (client_port, "SECUREEXAM_CLIENT_PORT")):
        if port_busy(port):
            print(f"ERROR: port {port} is already in use. SecureExam may already be running in")
            print(f"another window: close it first, or set {name} to a free port.")
            return 1

    # closing the terminal window or `kill` should also stop both services
    def _terminate(*_):
        raise KeyboardInterrupt
    for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _terminate)

    procs = []
    try:
        for module, port, service in (("storage.app", storage_port, "storage"),
                                      ("client.app", client_port, "client")):
            proc = subprocess.Popen([sys.executable, "-m", module], cwd=ROOT, env=env)
            procs.append(proc)
            deadline = time.time() + 60
            while not healthy(port, service):
                if proc.poll() is not None or time.time() > deadline:
                    print(f"ERROR: the {service} service did not start. See the message above.")
                    return 1
                time.sleep(0.2)
        url = f"http://127.0.0.1:{client_port}"
        print()
        print("=" * 62)
        print("  SecureExam is running")
        print(f"  Open in your browser:  {url}")
        print("  To stop:               press Ctrl+C in this window")
        print("  First time:            register 4 accounts, then follow each 'Next step'")
        print("  Illustrated guide:     Instructor_User_Guide.html (in this folder)")
        print("=" * 62, flush=True)
        desktop = os.name == "nt" or sys.platform == "darwin" or \
            os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
        if desktop and not os.environ.get("SECUREEXAM_NO_BROWSER"):
            try:
                webbrowser.open(url)
            except Exception:   # a missing browser must not stop the services
                pass
        reported = set()
        while any(p.poll() is None for p in procs):
            for p, service in zip(procs, ("storage", "client")):
                if p.poll() is not None and service not in reported:
                    reported.add(service)
                    print(f"NOTE: the {service} service has stopped. Press Ctrl+C, then start again.", flush=True)
            time.sleep(0.5)
        return 1
    except KeyboardInterrupt:
        print("\nStopping SecureExam ...", flush=True)
        return 0
    finally:
        stop(procs)


if __name__ == "__main__":
    sys.exit(main())
