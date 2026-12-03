#!/usr/bin/env python3
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path


PROXY = Path(__file__).resolve().parents[1] / "loopback_proxy.py"


class LoopbackProxyTest(unittest.TestCase):
    def test_relays_bytes_and_uses_selected_loopback_source(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        target_port = listener.getsockname()[1]
        observed = {}

        def target():
            connection, address = listener.accept()
            observed["source"] = address[0]
            data = connection.recv(16)
            connection.sendall(data + b"-ok")
            connection.close()
            listener.close()

        target_thread = threading.Thread(target=target, daemon=True)
        target_thread.start()
        proxy = subprocess.Popen(
            [
                sys.executable,
                str(PROXY),
                "--listen-ip",
                "127.0.0.1",
                "--source-ip",
                "127.0.0.1",
                "--target-port",
                str(target_port),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            proxy_port = int(proxy.stdout.readline().strip())
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as client:
                client.sendall(b"ping")
                self.assertEqual(client.recv(16), b"ping-ok")
            target_thread.join(timeout=5)
            self.assertEqual(observed["source"], "127.0.0.1")
        finally:
            proxy.terminate()
            proxy.wait(timeout=5)
            proxy.stdout.close()
            proxy.stderr.close()

    def test_rejects_non_loopback_source(self):
        result = subprocess.run(
            [
                sys.executable,
                str(PROXY),
                "--source-ip",
                "192.0.2.1",
                "--target-port",
                "9000",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("loopback", result.stderr)

    def test_rejects_public_backend(self):
        result = subprocess.run(
            [
                sys.executable,
                str(PROXY),
                "--target-host",
                "203.0.113.7",
                "--target-port",
                "9000",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RFC1918", result.stderr)


if __name__ == "__main__":
    unittest.main()
