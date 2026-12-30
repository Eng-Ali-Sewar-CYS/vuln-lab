"""Start the educational app on loopback with temporary, synthetic lab data."""
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, ProxyHandler

binary = Path(sys.argv[1]).resolve()
client = build_opener(ProxyHandler({}))

with tempfile.TemporaryDirectory() as tmp:
    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        port = port_socket.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    with subprocess.Popen(
        [str(binary), "--host", "127.0.0.1", "--port", str(port)],
        cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as process:
        try:
            for _ in range(50):
                if process.poll() is not None:
                    raise RuntimeError(f"Server stopped: {process.stderr.read().decode()}")
                try:
                    with client.open(base + "/health", timeout=1) as r:
                        assert r.status == 200 and r.read() == b"ok"
                    break
                except (URLError, OSError):
                    time.sleep(0.1)
            else:
                raise RuntimeError("Server did not become ready")
            with client.open(base + "/", timeout=2) as r:
                assert r.status == 200 and b"8 challenges" in r.read()
            with client.open(base + "/files?name=report.txt", timeout=2) as r:
                assert r.status == 200 and b"Quarterly report" in r.read()
            try:
                client.open(base + "/missing", timeout=2)
                raise AssertionError("Expected 404")
            except HTTPError as e:
                assert e.code == 404
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    assert (Path(tmp) / "labdata" / "public" / "report.txt").is_file()
    assert (Path(tmp) / "labdata" / "flag.txt").is_file()

with tempfile.TemporaryDirectory() as tmp:
    (Path(tmp) / "labdata").write_text("not a directory")
    broken = subprocess.run(
        [str(binary), "--host", "127.0.0.1", "--port", "0"], cwd=tmp,
        capture_output=True, text=True, timeout=5,
    )
    assert broken.returncode == 1 and "cannot initialize labdata" in broken.stderr

print("PASS: local server, health, 8-challenge index, lab data, 404, initialization errors")
