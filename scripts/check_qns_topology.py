#!/usr/bin/env python3
"""Check the effective Compose topology before building simulator endpoints."""

import json
import subprocess


def check_topology(config):
    services = config["services"]
    sim = services["sim"]["networks"]
    if set(sim) != {"leftnet", "rightnet"}:
        raise ValueError("simulator requires exactly leftnet and rightnet")
    for network, interface, role in (
        ("leftnet", "eth0", "client"),
        ("rightnet", "eth1", "server"),
    ):
        if sim[network].get("interface_name") != interface:
            raise ValueError(f"simulator requires {network} on {interface}")
        if set(services[role]["networks"]) != {network}:
            raise ValueError(f"{role} must connect only to {network}")


if __name__ == "__main__":
    rendered = subprocess.check_output(
        [
            "docker",
            "compose",
            "-f",
            "examples/interop/docker-compose.full.yml",
            "--profile",
            "generic",
            "config",
            "--format",
            "json",
        ],
        timeout=30,
    )
    check_topology(json.loads(rendered))
