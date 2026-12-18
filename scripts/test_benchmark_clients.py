# SPDX-License-Identifier: Apache-2.0
"""Run from the repository root after building the Go and Quinn test clients."""

import asyncio
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived

REPLY = b"HTTP/0.9 200 OK\r\nOK\n"


class BenchmarkClients(unittest.IsolatedAsyncioTestCase):
    async def test_verified_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("server", "other"):
                await asyncio.to_thread(
                    subprocess.run,
                    ["bash", "scripts/generate_interop_certs.sh", root / name],
                    timeout=15,
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
            config = QuicConfiguration(is_client=False, alpn_protocols=["hq-interop"])
            config.load_cert_chain(root / "server/cert.pem", root / "server/key.pem")
            for ca, reply, success in [
                ("server", REPLY, True),
                ("server", REPLY[:-1], False),
                ("server", REPLY + b"extra", False),
                ("other", REPLY, False),
            ]:
                await self.check_clients(config, root / ca / "ca.pem", reply, success)

    async def check_clients(self, config, ca, reply, success):
        requests = []

        class Responder(QuicConnectionProtocol):
            request = b""

            def quic_event_received(self, event):
                if isinstance(event, StreamDataReceived):
                    self.request += event.data
                    if event.end_stream:
                        requests.append(self.request)
                        self._quic.send_stream_data(
                            event.stream_id, reply, end_stream=True
                        )

        server = await serve(
            "127.0.0.1",
            0,
            configuration=config,
            create_protocol=Responder,
        )
        try:
            port = server._transport.get_extra_info("sockname")[1]
            addr = f"--addr=127.0.0.1:{port}"
            for args in (
                ["test-clients/quic-go-client/quic-go-test-client", addr],
                ["test-clients/quinn-client/target/release/quinn-test-client", addr],
                [
                    sys.executable,
                    "test-clients/aioquic-client/test_client.py",
                    "--host=127.0.0.1",
                    f"--port={port}",
                ],
            ):
                with self.subTest(client=args[0], ca=ca.parent.name, reply=reply):
                    requests.clear()
                    proc = await asyncio.create_subprocess_exec(
                        *args,
                        f"--benchmark-ca={ca}",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                    )
                    try:
                        output, _ = await asyncio.wait_for(proc.communicate(), 15)
                    finally:
                        if proc.returncode is None:
                            proc.kill()
                            await proc.wait()
                    self.assertEqual(proc.returncode == 0, success, output)
                    expected = [] if ca.parent.name == "other" else [b"GET /\r\n"]
                    self.assertEqual(requests, expected, output)
                    if reply != REPLY:
                        self.assertIn(b"benchmark response", output)
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
