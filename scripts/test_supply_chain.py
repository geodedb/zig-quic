#!/usr/bin/env python3
"""Run the real download and credential scripts against stand-in tools.

No test here touches the network or the host: every external command that
could is replaced by a stub on PATH, and HOME and TMPDIR are temporary.
"""

import io
import json
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
BASH = "/usr/bin/bash" if Path("/usr/bin/bash").exists() else "/bin/bash"

# Copies $STUB_PAYLOAD to whatever file -o/-O names, and logs the call.
FETCH_STUB = r"""
printf '%s\n' "$*" >> "$STUB_LOG/fetch"
out= url=
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-O|-qO) out="$2"; shift ;;
    -qO-) out=- ;;
    http*) url="$1" ;;
  esac
  shift
done
[ -n "$out" ] || out="${url##*/}"
case "$url" in
  *.sha256) sha256sum "$STUB_PAYLOAD" | awk '{print $1}' > "$out" ;;
  *.asc) exit 8 ;;
  *) cat "$STUB_PAYLOAD" > "$out" ;;
esac
"""


class ScriptCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="supply-chain-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ("bin", "home", "tmp", "log"):
            (self.root / name).mkdir()
        self.marker = self.root / "executed"
        self.payload = self.root / "payload"

    def stub(self, name, body):
        path = self.root / "bin" / name
        path.write_text(f"#!{BASH}\n{body}\n")
        path.chmod(0o755)

    def log(self, name):
        path = self.root / "log" / name
        return path.read_text() if path.exists() else ""

    def run_bash(self, *args, **extra):
        env = {
            "PATH": f"{self.root / 'bin'}:/usr/bin:/bin",
            "HOME": str(self.root / "home"),
            "TMPDIR": str(self.root / "tmp"),
            "STUB_LOG": str(self.root / "log"),
            "STUB_PAYLOAD": str(self.payload),
            **extra,
        }
        return subprocess.run(
            [BASH, *map(str, args)],
            env=env,
            cwd=self.root,
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
            stdin=subprocess.DEVNULL,
        )


class ZigDownloadTests(ScriptCase):
    def test_altered_zig_tarball_is_refused(self):
        self.payload.write_text("not the zig release")
        self.stub("curl", FETCH_STUB)
        self.stub("tar", f'touch "{self.marker}"')
        script = ROOT / "tools/high_parallel/fetch_zig.sh"
        for arch in ("amd64", "arm64"):
            result = self.run_bash(script, arch, self.root / "zig")
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("FAILED", result.stdout + result.stderr)
        self.assertFalse(self.marker.exists(), "unverified tarball was unpacked")

    def test_dockerfile_uses_the_verifying_script_and_a_pinned_base(self):
        text = (ROOT / "tools/high_parallel/Dockerfile").read_text()
        self.assertRegex(text, r"(?m)^FROM \S+@sha256:[0-9a-f]{64}$")
        self.assertIn("fetch_zig.sh", text)
        self.assertNotIn("ziglang.org", text)


class NixInstallerTests(ScriptCase):
    def test_altered_installer_is_not_executed(self):
        self.payload.write_text(f'#!/bin/sh\n# nix-store NIX_\ntouch "{self.marker}"\n')
        self.stub("curl", FETCH_STUB)
        self.stub("sudo", "exit 1")
        result = self.run_bash(SCRIPTS / "install_pkgs.sh", NONINTERACTIVE="1")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.marker.exists(), "altered installer ran")

    def test_direnv_comes_from_the_locked_nixpkgs(self):
        self.stub("nix", 'printf "%s\\n" "$*" >> "$STUB_LOG/nix"')
        self.stub("curl", "exit 1")
        self.stub("sudo", "exit 1")
        result = self.run_bash(SCRIPTS / "install_pkgs.sh", NONINTERACTIVE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        lock = json.loads((ROOT / "flake.lock").read_text())
        locked = lock["nodes"]["nixpkgs"]["locked"]
        self.assertIn(locked["rev"], self.log("nix"))
        self.assertIn(locked["narHash"], unquote(self.log("nix")))


class OpenSSLDownloadTests(ScriptCase):
    def build_tarball(self, version):
        configure = f'#!/bin/sh\ntouch "{self.marker}"\nexit 1\n'.encode()
        with tarfile.open(self.payload, "w:gz") as archive:
            info = tarfile.TarInfo(f"openssl-{version}/Configure")
            info.size, info.mode = len(configure), 0o755
            archive.addfile(info, io.BytesIO(configure))

    def install(self, version):
        self.build_tarball(version)
        self.stub("wget", FETCH_STUB)
        for name in ("sudo", "make", "cc", "perl"):
            self.stub(name, "exit 1")
        work = self.root / "work"
        work.mkdir()
        return self.run_bash(
            SCRIPTS / "install-openssl-fips.sh",
            OPENSSL_VERSION=version,
            OPENSSL_PREFIX=str(self.root / "ssl"),
            WORK=str(work),
        )

    def test_pinned_version_rejects_a_same_origin_checksum(self):
        result = self.install("3.6.3")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists(), "altered source was configured")

    def test_missing_signature_fails_by_default(self):
        result = self.install("3.9.9")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists(), "unsigned source was configured")
        self.assertIn("REQUIRE_GPG", result.stdout)


class ReplayScriptTests(ScriptCase):
    def replay(self, run):
        for name in ("git", "docker", "jq", "python3"):
            self.stub(name, "exit 1")
        self.stub("curl", 'printf "%s\\n" "$*" >> "$STUB_LOG/fetch"; exit 22')
        return self.run_bash(SCRIPTS / "interop_runner_replay.sh", "--run-url", run)

    def test_run_id_that_is_not_a_timestamp_is_rejected(self):
        for run in ("https://x/?run=../../etc/passwd", "a;b", "123abc"):
            result = self.replay(run)
            self.assertEqual(result.returncode, 2, f"{run}: {result.stderr}")
        self.assertEqual(self.log("fetch"), "")

    def test_run_result_is_written_to_a_private_file(self):
        self.replay("2026-02-16T09:04")
        outputs = re.findall(r"-o (\S+)", self.log("fetch"))
        self.assertTrue(outputs, "no download attempted")
        for output in outputs:
            self.assertNotEqual(output, "/tmp/interop-run-2026-02-16T09:04.json")
            self.assertTrue(output.startswith(str(self.root / "tmp")), output)

    def test_runner_and_its_requirements_are_pinned(self):
        text = (SCRIPTS / "interop_runner_replay.sh").read_text()
        self.assertNotIn("QUIC_INTEROP_RUNNER_REF:-master", text)
        for name in ("interop_runner_replay.sh", "interop_local.sh"):
            text = (SCRIPTS / name).read_text()
            self.assertIn("--require-hashes", text, name)
            self.assertNotIn("--upgrade pip", text, name)


class CredentialTests(ScriptCase):
    def test_tokens_never_appear_in_arguments(self):
        record = 'printf "%s\\n" "$*" >> "$STUB_LOG/argv"\n'
        self.stub("gh", record + '[ "$2" != token ] || echo gh-secret')
        self.stub(
            "vault",
            record
            + """
case "$*" in
  "token lookup"*) exit 1 ;;
  login*) cat >> "$STUB_LOG/stdin" ;;
  *cachix*) echo cachix-secret ;;
  *openai*) echo openai-secret ;;
esac""",
        )
        self.stub(
            "cachix", record + '[ "$1" != authtoken ] || cat >> "$STUB_LOG/stdin"'
        )
        result = self.run_bash(SCRIPTS / "devshell_auth.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        for secret in ("gh-secret", "cachix-secret", "openai-secret"):
            self.assertNotIn(secret, self.log("argv"))
        self.assertIn("gh-secret", self.log("stdin"))
        self.assertIn("cachix-secret", self.log("stdin"))

    def test_retry_secret_is_not_an_argument(self):
        text = (SCRIPTS / "interop_local.sh").read_text()
        self.assertNotRegex(text, r"RETRY_TOKEN_SECRET=\$")


class RepositoryRuleTests(ScriptCase):
    def tracked(self, *patterns):
        listed = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "--", *patterns],
            capture_output=True,
            text=True,
            check=True,
        )
        return [ROOT / line for line in listed.stdout.splitlines()]

    def test_no_fixed_tmp_file_names(self):
        fixed = re.compile(r"(?<![}\w-])/tmp/[\w$]")
        files = self.tracked(
            "scripts/*.sh",
            "test-clients/*.sh",
            "examples/interop/*.sh",
            "tools/*.sh",
            "Makefile",
        )
        found = [
            f"{path.relative_to(ROOT)}:{number}: {line.strip()}"
            for path in files
            for number, line in enumerate(path.read_text().splitlines(), 1)
            if fixed.search(line)
        ]
        self.assertEqual(found, [])

    def test_third_party_images_are_pinned_by_digest(self):
        image = re.compile(
            r"(?:image:\s*|[A-Z_]*IMAGE=|_image=\"?|IMAGE:-)"
            r"([a-z0-9.-]+/[a-z0-9._/-]+(?::[a-z]+)?)(?![\w.@/-])"
        )
        files = self.tracked(
            "scripts/*.sh",
            "examples/interop/*.sh",
            "examples/interop/*.yml",
            "interop/*.sh",
            "tools/*.yml",
        )
        found = [
            f"{path.relative_to(ROOT)}: {name}"
            for path in files
            for name in image.findall(path.read_text())
        ]
        self.assertEqual(found, [])

    def test_every_offered_implementation_resolves_to_a_digest(self):
        names = [
            "quic-go",
            "ngtcp2",
            "quiche",
            "picoquic",
            "aioquic",
            "msquic",
            "nginx",
            "kwik",
            "chrome",
            "neqo",
            "xquic",
            "lsquic",
            "haproxy",
            "quinn",
            "s2n-quic",
            "go-x-net",
            "sim",
            "alpine",
            "ubuntu",
        ]
        helper = SCRIPTS / "interop_images.sh"
        for name in names:
            result = self.run_bash("-c", f'. "{helper}" && interop_image {name}')
            self.assertRegex(result.stdout, r"@sha256:[0-9a-f]{64}\n$", name)
        result = self.run_bash("-c", f'. "{helper}" && interop_image mvfst')
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
