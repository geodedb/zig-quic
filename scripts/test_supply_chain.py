#!/usr/bin/env python3
"""Run the real download and credential scripts against stand-in tools.

No test here touches the network or the host: every external command that
could is replaced by a stub on PATH, and HOME and TMPDIR are temporary.
"""

import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import typing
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
  *.asc) [ -n "${STUB_ASC:-}" ] || exit 8; echo signature > "$out" ;;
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

    def install(self, version, **extra):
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
            **extra,
        )

    def signed_by(self, fingerprint):
        pinned = "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF"
        self.stub(
            "gpg",
            f"""
printf '%s\\n' "${{GNUPGHOME:-unset}}" >> "$STUB_LOG/gnupghome"
case "$*" in
  *--verify*)
    echo 'gpg: Good signature from "{pinned}"' >&2
    echo '[GNUPG:] VALIDSIG {fingerprint} 2026-06-09 1 0 4 0 1 10 00 {fingerprint}'
    ;;
esac""",
        )
        return self.install("3.9.9", STUB_ASC="1")

    def test_signer_is_read_from_validsig_not_from_message_text(self):
        result = self.signed_by("0" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists(), "wrong signer was accepted")

    def test_pinned_signer_is_accepted_with_a_private_keyring(self):
        self.signed_by("B146647E45A7B33947AB226B2A2C87D161692D40")
        self.assertTrue(self.marker.exists(), "pinned signer was refused")
        for home in self.log("gnupghome").split():
            self.assertTrue(home.startswith(str(self.root / "work")), home)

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


DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


class RepoCopyCase(ScriptCase):
    """Run scripts from a throwaway copy: they write below their own root."""

    def setUp(self):
        super().setUp()
        self.repo = self.root / "repo"
        shutil.copytree(SCRIPTS, self.repo / "scripts")
        shutil.copytree(
            ROOT / "interop",
            self.repo / "interop",
            ignore=shutil.ignore_patterns("quic-interop-runner", "logs*"),
        )


class RunnerImageTests(RepoCopyCase):
    IMPLEMENTATIONS: typing.ClassVar = {
        "quic-go": {"image": "martenseemann/quic-go-interop:latest", "url": "u"},
        "quiche": {"image": "cloudflare/quiche-qns:latest", "url": "u"},
        "mvfst": {
            "image": "ghcr.io/facebook/proxygen/mvfst-interop:latest",
            "url": "u",
        },
        "newcomer": {"image": "example/newcomer:latest", "url": "u"},
    }
    COMPOSE = """services:
  sim:
    image: martenseemann/quic-network-simulator
  server:
    image: $SERVER
  client:
    image: $CLIENT
  iperf_server:
    image: martenseemann/quic-interop-iperf-endpoint
  iperf_client:
    image: martenseemann/quic-interop-iperf-endpoint
"""
    # Keeps what the runner would have been given.
    RECORD = """
if [ "$1" = run.py ]; then
  printf '%s\\n' "$*" >> "$STUB_LOG/argv"
  cp implementations.json "$STUB_LOG/given.json"
  cp docker-compose.yml "$STUB_LOG/given.yml"
fi
"""

    def runner(self, path):
        runner = self.repo / path
        (runner / ".venv/bin").mkdir(parents=True)
        (runner / ".git").mkdir()
        (runner / "implementations.json").write_text(json.dumps(self.IMPLEMENTATIONS))
        (runner / "docker-compose.yml").write_text(self.COMPOSE)
        (runner / ".venv/bin/activate").write_text("deactivate() { :; }\n")
        for name, body in (("python", self.RECORD), ("pip", "")):
            path = runner / ".venv/bin" / name
            path.write_text(f"#!{BASH}\n{body}\n")
            path.chmod(0o755)
        return runner

    def assert_runner_was_pinned(self, runner):
        given = json.loads((self.root / "log/given.json").read_text())
        for name, entry in given.items():
            if name != "zig":
                self.assertRegex(entry["image"], DIGEST, name)
        self.assertIn("quiche", given)
        self.assertNotIn("mvfst", given)
        images = re.findall(r"image: (\S+)", (self.root / "log/given.yml").read_text())
        for image in images:
            if not image.startswith("$"):
                self.assertRegex(image, DIGEST)
        self.assertEqual(
            json.loads((runner / "implementations.json").read_text()),
            self.IMPLEMENTATIONS,
            "runner checkout not restored",
        )
        self.assertEqual((runner / "docker-compose.yml").read_text(), self.COMPOSE)

    def local(self, **extra):
        runner = self.runner("examples/interop/quic-interop-runner")
        self.stub("docker", "exit 0")
        self.stub("pip", "exit 0")
        self.stub("python", self.RECORD)
        result = self.run_bash(self.repo / "scripts/interop_local.sh", **extra)
        return runner, result

    def test_local_runner_gets_only_pinned_images(self):
        runner, result = self.local(IMPL="quiche", RETRY_TOKEN_SECRET="s3cret")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_runner_was_pinned(runner)
        self.assertNotIn("s3cret", self.log("argv"))
        self.assertRegex(result.stderr, r"SKIPPED \(no pinned digest\): .*mvfst")

    def test_local_runner_refuses_an_unpinned_or_unknown_request(self):
        for name in ("mvfst", "qiuche"):
            shutil.rmtree(self.repo / "examples", ignore_errors=True)
            _, result = self.local(IMPL=name)
            self.assertNotEqual(result.returncode, 0, name)
            self.assertIn(name, result.stderr)
        self.assertEqual(self.log("argv"), "")

    def test_replay_pins_images_and_names_what_it_drops(self):
        runner = self.runner("runner")
        self.stub("docker", "exit 0")
        self.stub("git", "echo abc123")
        self.stub(
            "curl",
            r"""
while [ $# -gt 0 ]; do [ "$1" != -o ] || out="$2"; shift; done
echo '{"tests":{"H":{"name":"handshake"}},"measurements":[]}' > "$out"
""",
        )
        result = self.run_bash(
            self.repo / "scripts/interop_runner_replay.sh",
            "--runner-dir",
            runner,
            "--no-fetch",
            "--no-build",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_runner_was_pinned(runner)
        for name in ("mvfst", "newcomer"):
            self.assertRegex(result.stderr, rf"SKIPPED \(no pinned digest\): .*{name}")
        summary = result.stdout.split("Interop replay finished")[1]
        self.assertIn("mvfst", summary)


class FullMatrixTests(RepoCopyCase):
    def full(self, implementations):
        for name in ("docker", "sudo", "sleep", "zig"):
            self.stub(name, "exit 0")
        return self.run_bash(
            self.repo / "scripts/interop_full.sh",
            "full",
            SKIP_BUILD="1",
            INTEROP_SKIP_EXTRAS="1",
            INTEROP_IMPLS=implementations,
        )

    def test_mistyped_implementation_fails(self):
        result = self.full("qiuc-go")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unknown", result.stdout)
        self.assertNotIn("All tests passed", result.stdout)

    def test_run_with_only_skips_is_not_a_pass(self):
        result = self.full("mvfst")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("no confirmed image digest for mvfst", result.stdout)
        self.assertNotIn("All tests passed", result.stdout)


class PathQuotingTests(ScriptCase):
    def test_make_log_directory_may_contain_spaces(self):
        logs = self.root / "a b"
        for target in ("log-dir", "bench-compare"):
            flags = ["-n"] if target == "bench-compare" else []
            result = subprocess.run(
                ["make", "-C", str(ROOT), *flags, target, f"LOG_DIR={logs}"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(logs.is_dir())
        self.assertIn(f'--output="{logs}/quic-current-bench.json"', result.stdout)

    def test_suite_log_paths_survive_eval(self):
        text = (SCRIPTS / "test_suite.sh").read_text()
        self.assertNotRegex(text, r'"cat \$\{LOG_DIR\}')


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
        fixed = re.compile(r"(?<![\w}])/tmp/[\w$]")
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
            if fixed.search(line.replace("${TMPDIR:-/tmp}", "$TMPDIR"))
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

    def table(self):
        text = (SCRIPTS / "interop_images.sh").read_text()
        return re.findall(r"(?m)^[a-z0-9-]+ (\S+@sha256:[0-9a-f]{64})$", text)

    def test_known_images_are_never_named_without_a_digest(self):
        repositories = [r.split("@")[0] for r in self.table() if "/" in r]
        files = self.tracked(
            "scripts/*.sh",
            "examples/interop/*.sh",
            "examples/interop/*.yml",
            "interop/*.sh",
        )
        found = [
            f"{path.relative_to(ROOT)}: {name}"
            for path in files
            for name in repositories
            if path.name != "interop_images.sh"
            and re.search(rf"{re.escape(name)}(?![\w./@-])", path.read_text())
        ]
        self.assertEqual(found, [])

    def test_compose_files_use_the_table_digests(self):
        table = set(self.table())
        for path in self.tracked("examples/interop/*.yml"):
            for image in re.findall(r"image: (\S+@sha256:\S+)", path.read_text()):
                self.assertIn(image, table, path.name)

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
