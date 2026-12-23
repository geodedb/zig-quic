FROM martenseemann/quic-network-simulator-endpoint@sha256:78d81987a522d543e0781f89c46954a6427588f891b52456f744391ac2b9909b

# Expect a prebuilt qns-endpoint copied from host to make builds deterministic and offline-friendly.
# Build locally before invoking docker:
#   zig build -Drelease-safe=true install qns-endpoint

WORKDIR /quic

# /setup.sh (from the base image) requires root + CAP_NET_ADMIN to configure
# networking for the simulator. We still run the actual endpoint binary as an
# unprivileged user after setup.
RUN groupadd -r quic && useradd -r -g quic -d /nonexistent -s /usr/sbin/nologin quic \
    && mkdir -p /quic /quic/certs /logs/qlog /downloads /www \
    && chown -R quic:quic /quic /logs /downloads /www

# Copy the endpoint binary
COPY zig-out/bin/qns-endpoint /usr/local/bin/qns-endpoint

# Create version file from git if available
RUN echo "zig-quic-$(date +%Y%m%d)" > /quic/version.txt || echo "zig-quic-dev" > /quic/version.txt

# Copy our custom run_endpoint.sh
COPY examples/interop/zig-qns/run_endpoint.sh /run_endpoint.sh
RUN chmod +x /run_endpoint.sh /usr/local/bin/qns-endpoint

HEALTHCHECK --interval=10s --timeout=3s --retries=3 CMD ["pgrep", "-x", "qns-endpoint"]

# SF-026: Drop to unprivileged user for the endpoint process.
#
# NOTE: The container MUST start as root so the base image's /setup.sh can
# configure routes (CAP_NET_ADMIN netlink / SIOCADDRT ops). The privilege
# drop to 'quic' happens AFTER /setup.sh in run_endpoint.sh via
# `setpriv --reuid=quic --regid=quic --clear-groups -- qns-endpoint ...`.
# A `USER quic` directive here would short-circuit /setup.sh's netlink
# calls and break interop at container start.

ENTRYPOINT ["/run_endpoint.sh"]
