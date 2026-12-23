#!/usr/bin/env bash
set -euo pipefail

# Local helper to run a subset of interop cases using the python interop runner.
# Builds the zig-qns image and then invokes the runner pairing it with quic-go
# (or any other implementation specified via IMPL env var).
#
# Usage:
#   scripts/interop_local.sh            # build image + run handshake + transfer with quic-go
#   TESTS=handshake,transfer IMPL=quiche scripts/interop_local.sh

ROOT=$(dirname "$0")/..
SCRIPT_DIR="$(cd -- "$(dirname "$0")" && pwd)"
LOCK="${SCRIPT_DIR}/interop-runner-requirements.lock"
ZIG_IMPL_JSON="${SCRIPT_DIR}/../interop/implementations.json"
# shellcheck source=scripts/interop_images.sh
. "${SCRIPT_DIR}/interop_images.sh"
pushd "$ROOT" >/dev/null

IMAGE_TAG=zig-qns:local
echo "[interop] Building local zig-qns image (root context)..."
docker build -t $IMAGE_TAG -f examples/interop/zig-qns/Dockerfile .

RUNNER_DIR=examples/interop/quic-interop-runner
pushd "$RUNNER_DIR" >/dev/null
# Create isolated virtualenv for runner deps to avoid system / read-only store issues.
if [[ ! -d .venv ]]; then
	echo "[interop] Creating local Python virtualenv" >&2
	python3 -m venv .venv
fi
source .venv/bin/activate
pip install --require-hashes -r "$LOCK" >/dev/null 2>&1 || {
	echo "[interop] ERROR: failed to install Python requirements" >&2
	deactivate || true
	exit 1
}

# Do not modify the submodule's implementations.json. Use a shim via PYTHONPATH and environment.
export ZIG_IMAGE_TAG="$IMAGE_TAG"
export ZIG_IMPL_URL="https://gitlab.com/devnw/zig/quic"

TESTS=${TESTS:-handshake,transfer}
# If IMPL is 'all', exercise all other known implementations as server with zig client.
IMPL=${IMPL:-quic-go}

echo "[interop] Running tests $TESTS against $IMPL"
# The runner pulls whatever its own files name, so pin them for this run.
RUNNER_ABS="$(pwd)"
trap 'interop_restore_runner "$RUNNER_ABS"' EXIT
interop_pin_runner "$RUNNER_ABS" "$ZIG_IMPL_JSON"
if [[ "$IMPL" != "all" ]]; then
	for name in ${IMPL//,/ }; do
		if ! jq -e --arg name "$name" 'has($name)' implementations.json >/dev/null; then
			echo "[interop] ERROR: '${name}' is unknown or has no pinned digest" >&2
			exit 1
		fi
	done
fi

# Prepare a local logs directory for this invocation (mirrors runner output layout)
RUN_LOG_DIR="logs"
mkdir -p "$RUN_LOG_DIR"

# Sanity cleanup and override setup
rm -f __pycache__/interop*.pyc 2>/dev/null || true
# Prepend our shadow patch directory so 'import interop' resolves to shim first.
PYTHONPATH="$(pwd)/../zig-wrapper/interop_runner_patch:${PYTHONPATH:-}" export PYTHONPATH
export PYTHON_INTEROP_OVERRIDE=1
python - <<'EOF'
import importlib, sys
try:
	m=importlib.import_module('interop')
	assert hasattr(m,'InteropRunner')
	from implementations import IMPLEMENTATIONS
	assert 'zig' in IMPLEMENTATIONS or 'ZIG_IMAGE_TAG' in __import__('os').environ
	print('[interop] Shadow interop module active; using shim IMPLEMENTATIONS (no submodule edits)')
except Exception as e:
	print('[interop] ERROR: failed to import shadow interop module:', e, file=sys.stderr)
	sys.exit(1)
EOF

# Run interop tests; always continue to allow log summarization even on failure.
if [[ "$IMPL" == "all" ]]; then
	# Every pinned implementation except zig.
	ALL_SERVERS=$(jq -r '[keys[] | select(. != "zig")] | join(",")' implementations.json)
	ZIG_VERBOSE=1 python run.py -t $TESTS -c zig -s "$ALL_SERVERS" -r zig=$IMAGE_TAG --no-auto-unsupported zig || true
else
	ZIG_VERBOSE=1 python run.py -t $TESTS -c zig -s $IMPL -r zig=$IMAGE_TAG --no-auto-unsupported zig,$IMPL || true
fi

LOG_DIR="logs"
echo "[interop] Parsing path validation events in $LOG_DIR (server/client/endpoint logs if present)"
MATCHES=$(grep -R "path: \(change detected\|validated\)" "$LOG_DIR" 2>/dev/null || true)
if [[ -n "$MATCHES" ]]; then
	echo "[interop][path] Events detected:" >&2
	echo "$MATCHES" >&2
else
	echo "[interop][path] No path validation events found" >&2
fi

echo "Logs are under examples/interop/quic-interop-runner/$LOG_DIR"
deactivate || true
popd >/dev/null
popd >/dev/null
