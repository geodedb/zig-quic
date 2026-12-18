#!/usr/bin/env python3
"""Exercise simulator acceptance and failure cleanup without network privileges."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from check_qns_topology import check_topology
from ci_qns import Runner, execute, finished_at


class FinishTimeTests(unittest.TestCase):
    def test_boundary_uses_nanoseconds(self):
        def finish(fraction):
            return finished_at({"FinishedAt": f"2026-12-17T01:02:03.{fraction}Z"})

        self.assertLess(finish("119999999"), finish("12"))
        self.assertEqual(finish("12"), finish("120000000"))
        self.assertLess(finish("12"), finish("120000001"))

    def test_unset_or_malformed_time_is_not_a_completed_process(self):
        for value in ("0001-01-01T00:00:00Z", "2026-02-30T00:00:00Z", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                finished_at({"FinishedAt": value})


class TopologyTests(unittest.TestCase):
    def test_bundled_compose_must_preserve_simulator_interfaces(self):
        sim = {
            "leftnet": {"interface_name": "eth0"},
            "rightnet": {"interface_name": "eth1"},
        }
        services = {
            "sim": {"networks": sim},
            "client": {"networks": {"leftnet": {}}},
            "server": {"networks": {"rightnet": {}}},
        }
        config = {"services": services}
        check_topology(config)
        for wrong in ({}, {"interface_name": "eth1"}):
            sim["leftnet"] = wrong
            with self.assertRaises(ValueError):
                check_topology(config)
        sim["leftnet"] = {"interface_name": "eth0"}
        services["server"]["networks"]["leftnet"] = {}
        with self.assertRaises(ValueError):
            check_topology(config)


class FakeDocker:
    def __init__(self, assets, failure=None):
        self.assets = assets
        self.failure = failure
        self.down = False
        self.attempts = 0
        self.removals = 0
        self.created = False
        self.reaped = 0
        self.simulator_fresh = False

    def __call__(self, command, *, env, timeout=30, log=None):
        if log:
            log.write_text("container diagnostics\n")
        if command[1] == "rm":
            if command[2:] != ["-v", "c" * 64] or not self.created:
                raise AssertionError("Unexpected container removal")
            self.created = False
            self.reaped += 1
            return ""
        if command[1] == "inspect":
            client = command[-1] == "a" * 64
            state = {
                "Status": "exited",
                "ExitCode": 0 if client else 143,
                "FinishedAt": "2026-12-17T01:02:03.12Z"
                if client
                else "2026-12-17T01:02:03.123456789Z",
                "OOMKilled": False,
                "Error": "",
            }
            if self.failure == "client-exit" and client:
                state["ExitCode"] = 17
            if self.failure == "server-exit" and not client:
                state["ExitCode"] = 23
            if (
                self.failure in ("server-early-kill", "server-early-term")
                and not client
            ):
                state["ExitCode"] = 137 if self.failure == "server-early-kill" else 143
                state["FinishedAt"] = "2026-12-17T01:02:03.119999999Z"
            if self.failure == "missing-finish" and client:
                del state["FinishedAt"]
            if self.failure == "invalid-finish" and not client:
                state["FinishedAt"] = "not a timestamp"
            if self.failure == "oom":
                state["OOMKilled"] = True
            return json.dumps(state)
        args = command[command.index("generic") + 1 :]
        if args[0] == "down":
            self.down = True
            if self.failure == "cleanup":
                raise RuntimeError("cleanup failed")
        elif args[0] == "rm":
            self.removals += 1
            if "sim" in args:
                self.simulator_fresh = False
        elif args[0] == "ps":
            if "created" in args:
                if args[-3:] != ["server", "client", "sim"]:
                    raise AssertionError("Missing service selection")
                if self.failure == "invalid-created-id":
                    return "unexpected"
                return "c" * 64 if self.created else ""
            if "--status" in args:
                return "sim\n"
            if self.failure == "missing-container":
                return ""
            return ("a" if args[-1] == "client" else "b") * 64
        elif args[0] == "up" and args[-1] == "sim":
            if self.created:
                raise RuntimeError("Container name already in use")
            if self.failure == "create-timeout" and not self.reaped:
                self.created = True
                raise subprocess.TimeoutExpired(command, timeout)
            self.simulator_fresh = True
        elif args[0] == "up" and "server" in args:
            self.attempts += 1
            if self.failure == "stale-simulator" and not self.simulator_fresh:
                raise RuntimeError("simulator retained the previous endpoints")
            self.simulator_fresh = False
            if self.failure == "compose":
                raise RuntimeError("compose exited 2")
            if self.failure == "timeout":
                raise subprocess.TimeoutExpired(command, timeout)
            if self.failure != "missing-download":
                output = self.assets / "downloads/5000"
                if self.failure == "symlink":
                    output.symlink_to(self.assets / "www/5000")
                else:
                    payload = (self.assets / "www/5000").read_bytes()
                    if self.failure == "corrupt":
                        payload = bytes([payload[0] ^ 1]) + payload[1:]
                    elif self.failure == "truncated":
                        payload = payload[:-1]
                    elif self.failure == "oversized":
                        payload += b"extra"
                    output.write_bytes(payload)
        elif args[0] == "logs" and self.failure == "logs":
            raise RuntimeError("logs failed")
        return ""


class SimulatorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="qns-result-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.assets = self.root / "examples/interop/quic-network-simulator"
        (self.assets / "www").mkdir(parents=True)
        (self.assets / "www/5000").write_bytes(bytes(range(250)) * 20)

    def run_driver(self, failure=None):
        docker = FakeDocker(self.assets, failure)
        runner = Runner(self.root, {"QUIC_GO_IMAGE": "pinned-peer"}, docker)
        code = runner.run()
        report = json.loads((runner.results / "result.json").read_text())
        self.assertTrue(docker.down)
        return code, report, docker, runner

    def test_all_four_directions_require_actual_payloads(self):
        code, report, docker, runner = self.run_driver()
        self.assertEqual(code, 0)
        self.assertEqual(docker.attempts, 4)
        self.assertEqual(len(report["cases"]), 4)
        for case in report["cases"]:
            self.assertTrue(case["passed"])
            self.assertEqual(case["bytes"], 5000)
            self.assertEqual(
                (runner.results / case["name"] / "downloads/5000").read_bytes(),
                (self.assets / "www/5000").read_bytes(),
            )

    def test_created_simulator_after_timeout_does_not_block_remaining_cases(self):
        code, report, docker, _ = self.run_driver("create-timeout")
        self.assertEqual(code, 1)
        self.assertEqual(docker.reaped, 1)
        self.assertFalse(docker.created)
        self.assertEqual(
            [c["passed"] for c in report["cases"]], [False, True, True, True]
        )

    def test_unknown_container_identifier_is_never_removed(self):
        code, report, docker, _ = self.run_driver("invalid-created-id")
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])
        self.assertEqual(docker.reaped, 0)

    def test_each_process_or_payload_failure_rejects_the_job(self):
        for failure in (
            "compose",
            "timeout",
            "client-exit",
            "server-exit",
            "server-early-kill",
            "server-early-term",
            "missing-finish",
            "invalid-finish",
            "oom",
            "missing-container",
            "missing-download",
            "corrupt",
            "truncated",
            "oversized",
            "symlink",
        ):
            with self.subTest(failure=failure):
                code, report, docker, _ = self.run_driver(failure)
                self.assertEqual(code, 1)
                self.assertFalse(report["passed"])
                self.assertEqual(docker.attempts, 4)
                self.assertTrue(all(not case["passed"] for case in report["cases"]))

    def test_replacing_endpoints_does_not_reuse_simulator_state(self):
        code, report, docker, _ = self.run_driver("stale-simulator")
        self.assertEqual(code, 0)
        self.assertEqual(docker.attempts, 4)
        self.assertTrue(all(case["passed"] for case in report["cases"]))

    def test_stale_matching_file_cannot_satisfy_a_new_case(self):
        downloads = self.assets / "downloads"
        downloads.mkdir()
        (downloads / "5000").write_bytes((self.assets / "www/5000").read_bytes())
        code, report, _, runner = self.run_driver("missing-download")
        self.assertEqual(code, 1)
        first = report["cases"][0]
        self.assertTrue(
            (
                runner.results / first["name"] / "previous-output/downloads/5000"
            ).is_file()
        )
        self.assertFalse(first["passed"])

    def test_failure_to_collect_logs_still_removes_endpoints(self):
        code, report, docker, _ = self.run_driver("logs")
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])
        self.assertEqual(docker.removals, 8)

    def test_final_cleanup_failure_is_not_success(self):
        code, report, _, _ = self.run_driver("cleanup")
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])

    def test_empty_source_is_not_a_transfer(self):
        (self.assets / "www/5000").write_bytes(b"")
        code, report, docker, _ = self.run_driver()
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])
        self.assertEqual(docker.attempts, 0)


class CommandTests(unittest.TestCase):
    def test_real_nonzero_process_propagates(self):
        with self.assertRaisesRegex(RuntimeError, "exited 19"):
            execute([sys.executable, "-c", "raise SystemExit(19)"], env=os.environ)

    def test_real_process_timeout_is_bounded_and_propagates(self):
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            execute(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                env=os.environ,
                timeout=0.05,
            )
        self.assertLess(time.monotonic() - started, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
