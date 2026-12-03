#!/usr/bin/env python3
"""Recreate the private Kurtosis target EL+CL beneath one host cgroup.

Run only before fixture creation. This preserves image digests, commands,
environment, volumes, labels, addresses, and published ports from Docker's
live configuration. The producer and control remain outside the target group.
"""

import json
import os
import pathlib
import subprocess
import sys

ENCLAVE = os.environ.get("ENCLAVE_NAME", "vec012private")
SERVICES = ("el-2-geth-lighthouse", "cl-2-lighthouse-geth")
CGROUP = "/vec012-target"
OUT = pathlib.Path(os.environ.get("REHOME_OUT_DIR", "runs/rehome-target"))


def check(*args):
    return subprocess.check_output(args, text=True).strip()


def inspect(service):
    ids = check(
        "docker", "ps", "-a", "--filter", f"label=com.kurtosistech.enclave-name={ENCLAVE}",
        "--filter", f"label=com.kurtosistech.id={service}", "--format", "{{.ID}}",
    ).splitlines()
    if len(ids) != 1:
        raise RuntimeError(f"expected exactly one {service} container; found {len(ids)}")
    return json.loads(check("docker", "inspect", ids[0]))[0]


def run_args(d):
    networks = d["NetworkSettings"]["Networks"]
    if len(networks) != 1:
        raise RuntimeError(f"unexpected networks for {d['Name']}: {list(networks)}")
    network_name, endpoint = next(iter(networks.items()))
    if not network_name.startswith("kt-") or not endpoint["IPAddress"]:
        raise RuntimeError("missing private Kurtosis network or target IP")
    cfg = d["Config"]
    if cfg["Entrypoint"] != ["sh", "-c"] or len(cfg["Cmd"]) != 1:
        raise RuntimeError("unexpected entrypoint or command")
    if "@sha256:" not in cfg["Image"]:
        raise RuntimeError("target image is not pinned by digest")
    args = [
        "docker", "run", "-d", "--name", d["Name"].lstrip("/"),
        "--cgroup-parent", CGROUP, "--network", network_name,
        "--ip", endpoint["IPAddress"],
    ]
    for alias in endpoint.get("Aliases") or []:
        if alias and alias != d["Id"][:12]:
            args += ["--network-alias", alias]
    for bind in d["HostConfig"].get("Binds") or []:
        args += ["-v", bind]
    for env in cfg.get("Env") or []:
        args += ["-e", env]
    for key, value in (cfg.get("Labels") or {}).items():
        args += ["--label", f"{key}={value}"]
    for port, bindings in (d["NetworkSettings"].get("Ports") or {}).items():
        for binding in bindings or []:
            host_port = binding.get("HostPort")
            if host_port:
                host_ip = binding.get("HostIp") or "127.0.0.1"
                args += ["-p", f"{host_ip}:{host_port}:{port}"]
    if cfg.get("WorkingDir"):
        args += ["--workdir", cfg["WorkingDir"]]
    if cfg.get("User"):
        args += ["--user", cfg["User"]]
    args += ["--entrypoint", "sh", cfg["Image"], "-c", cfg["Cmd"][0]]
    return args


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    originals = {service: inspect(service) for service in SERVICES}
    for service, data in originals.items():
        (OUT / f"{service}-original.json").write_text(json.dumps(data, indent=2) + "\n")
    if check("cat", "/sys/fs/cgroup/vec012-target/memory.max") != "32000000000":
        raise RuntimeError("shared target cap is not exactly 32,000,000,000 bytes")
    if check("cat", "/sys/fs/cgroup/vec012-target/memory.swap.max") != "0":
        raise RuntimeError("shared target swap cap is not zero")
    for service in reversed(SERVICES):
        subprocess.run(["docker", "stop", originals[service]["Id"]], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", originals[service]["Id"]], check=True, stdout=subprocess.DEVNULL)
    for service in SERVICES:
        args = run_args(originals[service])
        new_id = check(*args)
        data = json.loads(check("docker", "inspect", new_id))[0]
        (OUT / f"{service}-recreated.json").write_text(json.dumps(data, indent=2) + "\n")
        pid = int(data["State"]["Pid"])
        cgroup_path = pathlib.Path(f"/proc/{pid}/cgroup").read_text().strip().split(":")[-1]
        if not cgroup_path.startswith(CGROUP + "/"):
            raise RuntimeError(f"{service} not in shared target group: {cgroup_path}")
        print(f"{service}: {new_id[:12]} pid={pid} cgroup={cgroup_path}")
    if len(check("find", "/sys/fs/cgroup/vec012-target", "-mindepth", "1", "-maxdepth", "1", "-type", "d").splitlines()) != 2:
        raise RuntimeError("target cgroup must have exactly two container children")
    print("verified: both target services share the exact 32 GB no-swap parent")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, RuntimeError) as exc:
        print(f"[error] {exc}", file=sys.stderr)
        sys.exit(1)
