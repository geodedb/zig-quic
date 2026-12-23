FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates curl git libssl-dev xz-utils \
    && rm -rf /var/lib/apt/lists/*

COPY fetch_zig.sh /usr/local/bin/fetch_zig.sh
RUN bash /usr/local/bin/fetch_zig.sh "${TARGETARCH:-amd64}" /opt/zig \
    && ln -s /opt/zig/zig /usr/local/bin/zig

WORKDIR /workspace

ENV HOME=/tmp \
    ZIG_LOCAL_CACHE_DIR=/tmp/zig-local-cache \
    ZIG_GLOBAL_CACHE_DIR=/tmp/zig-global-cache

# Drop to an unprivileged user before running the test binary. /tmp is
# world-writable (sticky bit) so ZIG_*_CACHE_DIR and HOME both remain usable
# for a non-root user; /workspace is chowned in case sources are baked in
# rather than bind-mounted at runtime.
RUN groupadd -r -g 10001 zig && useradd -r -u 10001 -g zig -d /nonexistent -s /usr/sbin/nologin zig \
    && chown -R zig:zig /workspace
USER 10001:10001

CMD ["bash", "-lc", "zig version && zig build test -Dtest-filter=high_parallel_scale"]
