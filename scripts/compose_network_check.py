#!/usr/bin/env python3
"""The network of the web in docker-compose.deploy.yml (#907, misfits-web#1360).

email-api publishes its port on 127.0.0.1 of the host only: a container that
maps the name email-api to the gateway of the host (extra_hosts
"email-api:host-gateway") reaches nothing on port 8000. On 29/11/2026 the
deploy recreated misfits-web with that mapping: the external accounts
answered 502 and the rewrites of /api/* failed. On mailnet, Docker resolves
email-api itself.

Fails when a service maps email-api in its extra_hosts, or when misfits-web is
not on the network of email-api.
"""
import sys

import yaml


def problems(compose: dict) -> list[str]:
    services = compose.get("services") or {}
    found = []
    for name, service in services.items():
        for host in service.get("extra_hosts") or []:
            if str(host).split(":", 1)[0].strip() == "email-api":
                found.append(f"{name}: extra_hosts maps email-api ({host}); on mailnet Docker resolves it")
    networks = lambda name: set(services.get(name, {}).get("networks") or [])
    if "misfits-web" in services and "email-api" in services and not networks("misfits-web") & networks("email-api"):
        found.append("misfits-web is on no network of email-api")
    return found


def main(path: str) -> int:
    with open(path, encoding="utf-8") as handle:
        found = problems(yaml.safe_load(handle))
    for line in found:
        print(f"FAIL: {line}")
    if not found:
        print(f"ok: {path}: email-api resolved by Docker on the network of misfits-web")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "docker-compose.deploy.yml"))
