# shellcheck shell=bash
# Digest pins for the third-party images the interop scripts run. Several of
# them get NET_ADMIN, so a moving tag must never be pulled.
#
# Source this file; do not execute it. To refresh a pin, read the digest from
# the registry and update it here and in examples/interop/docker-compose.*.yml:
#   docker buildx imagetools inspect <repository>:<tag>
# Read 2026-12-22 from each registry, tag :latest (msquic: :main).
#
# mvfst is absent: ghcr.io/facebook/proxygen/mvfst-interop answers 403, so no
# digest could be confirmed. It stays unavailable until one can.

interop_image_table() {
  cat <<'PINS'
quic-go martenseemann/quic-go-interop@sha256:4dce3753b48965072ab837c9b9056d046810618f5687874cdd684e10f7eb2452
ngtcp2 ghcr.io/ngtcp2/ngtcp2-interop@sha256:734bc5067b877033e300d091d0b42d093226558ef4354d0cfccd17fa49fb84bf
quiche cloudflare/quiche-qns@sha256:6bc7ff18111401af5a4207eeb1c009ae68a66066e50d395ed86cb1059674f923
picoquic privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce
aioquic aiortc/aioquic-qns@sha256:f33791e9588c1d19ec5aec6dcd29c268444692c48dfb88ec948a80da6e118908
msquic ghcr.io/microsoft/msquic/qns@sha256:8a74d45df192c3ec43361c1c32bfddf9f3405c3412e4071c72e49eaa80a0998c
nginx ghcr.io/nginx/nginx-quic-qns@sha256:834b72250f10fca76288dbed38848f28f05056ea66e6aca85a8248d35b749048
kwik peterdoornbosch/kwik_n_flupke-interop@sha256:0a6343ddbeedbf37e519b253f1e1e658a6eb0b567dc07f5ad48a33b11cff9341
chrome martenseemann/chrome-quic-interop-runner@sha256:5f0762811a21631d656a8e321e577538e1a0ef8541967f7db346a8eadbf1491a
neqo ghcr.io/mozilla/neqo-qns@sha256:6d8d2ac513fdc3a0ade867c4abc38f777751fec6c600c35b5d7a486812269a80
xquic ghcr.io/alibaba/xquic/xquic-interop@sha256:f9d0b18e24bcfa5f5d6a9e4fe2bc37254c19ed5c21ff2415f12447f20f8c845b
lsquic litespeedtech/lsquic-qir@sha256:7819190d3b19ac4f1a9b85d994fdc3a6de900973376d1c7dad345641c3fb28c8
haproxy haproxytech/haproxy-qns@sha256:c6f9665109c5180f2799ce54f9c661e55ddc20e6a2ff1264af0ce55a801c11dc
quinn stammw/quinn-interop@sha256:5205c84e200ef1a999be602ed6eeec9a216f25ce27d5eac690fa1540ec73f355
s2n-quic ghcr.io/aws/s2n-quic/s2n-quic-qns@sha256:bd401f8a149efe06289249f56fd22b7cc683d76e5c0c8d56486289d4153407ef
go-x-net us-central1-docker.pkg.dev/golang-interop-testing/quic/go-x-net@sha256:d18fa4cfbd84bd43768bce72af9569ad8e56c47a91e31a26f8ae283bab0536a2
sim martenseemann/quic-network-simulator@sha256:9ad1d3a2eb9e02957c6750fd92dc27378622f8a04c2c982d876d169ebbdfa2e1
iperf martenseemann/quic-interop-iperf-endpoint@sha256:cb50cc8019d45d9cad5faecbe46a3c21dd5e871949819a5175423755a9045106
alpine alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
ubuntu ubuntu@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
PINS
}

# Print the pinned reference for an implementation; fail when there is none.
interop_image() {
  interop_image_table |
    awk -v name="$1" '$1 == name { print $2; found = 1 } END { exit !found }'
}

# The same table as a JSON object, {"name": "reference"}.
interop_pins_json() {
  interop_image_table |
    jq -Rn '[inputs | split(" ") | {(.[0]): .[1]}] | add'
}

# Known implementations that have no confirmed digest. Only these may be
# skipped; any other name without a pin is an error.
interop_unpinned() {
  case "$1" in
    mvfst) return 0 ;;
    *) return 1 ;;
  esac
}

# Put back the runner files that interop_pin_runner replaced.
interop_restore_runner() {
  local file
  for file in implementations.json docker-compose.yml; do
    if [[ -f "$1/$file.orig" ]]; then
      mv "$1/$file.orig" "$1/$file"
    fi
  done
}

# interop_pin_runner <runner checkout> <extra implementations.json>
#
# Rewrite a quic-interop-runner checkout so that it pulls only pinned images,
# merging in the extra entries. Implementations without a pin are removed,
# reported on stderr and left in INTEROP_DROPPED. Callers must run
# interop_restore_runner when done.
interop_pin_runner() {
  local dir="$1" extra="$2" pins sim iperf
  interop_restore_runner "$dir" # left over from an interrupted run
  pins="$(interop_pins_json)" || return 1
  sim="$(interop_image sim)" || return 1
  iperf="$(interop_image iperf)" || return 1
  cp "$dir/implementations.json" "$dir/implementations.json.orig" || return 1
  cp "$dir/docker-compose.yml" "$dir/docker-compose.yml.orig" || return 1

  INTEROP_DROPPED="$(jq -r --argjson pins "$pins" \
    '[keys[] | select($pins[.] | not)] | join(" ")' \
    "$dir/implementations.json.orig")" || return 1
  jq -s --argjson pins "$pins" \
    '(.[0] | with_entries(select($pins[.key]) | .value.image = $pins[.key])) * .[1]' \
    "$dir/implementations.json.orig" "$extra" >"$dir/implementations.json" || return 1
  sed -e "s|image: *martenseemann/quic-network-simulator *\$|image: ${sim}|" \
    -e "s|image: *martenseemann/quic-interop-iperf-endpoint *\$|image: ${iperf}|" \
    "$dir/docker-compose.yml.orig" >"$dir/docker-compose.yml" || return 1

  # Anything left that is neither a variable nor a digest is a moving tag.
  if grep -E '^[[:space:]]*image:' "$dir/docker-compose.yml" |
    grep -vE 'image:[[:space:]]*(\$|[^[:space:]]+@sha256:[0-9a-f]{64})' >&2; then
    echo "Unpinned image in ${dir}/docker-compose.yml" >&2
    return 1
  fi
  if [[ -n "$INTEROP_DROPPED" ]]; then
    echo "SKIPPED (no pinned digest): ${INTEROP_DROPPED}" >&2
  fi
}
