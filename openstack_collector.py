#!/usr/bin/env python3
"""Сборщик инфраструктуры OpenStack по конфигурации без изменения объектов."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

from secure_output import (
    SecurityPolicy,
    encrypt_run_directory,
    load_security_policy,
    private_directory,
    redact_text,
    secure_text_writer,
)
from vm_topology import build_vm_topology, render_drawio


SCRIPT_DIR = Path(__file__).resolve().parent
PRINT_LOCK = threading.Lock()
SECURITY_POLICY: Optional[SecurityPolicy] = None
SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
PLACEHOLDER = re.compile(r"(^<.*>$|CHANGE_ME|EXAMPLE|\.invalid$)", re.I)
FORBIDDEN_COMMAND = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+-n\s+)?(?:"
    r"rm\b|mv\b|cp\b|tee\b|reboot\b|shutdown\b|poweroff\b|halt\b|"
    r"sed\s+-i\b|dnf\s+(?:install|remove|upgrade|update)\b|"
    r"systemctl\s+(?:restart|stop|start|enable|disable)\b|"
    r"virsh\s+(?:destroy|undefine|start|shutdown|reboot)\b|"
    r"openstack\s+server\s+(?:delete|stop|start|reboot|set|unset|migrate|resize)\b"
    r")",
    re.I,
)


@dataclass(frozen=True)
class Site:
    name: str
    transport: str
    proxy: str
    teleport_user: str
    ssh_login: str
    cluster: str
    insecure: bool
    ssh_options: str
    command_prefix: str


@dataclass(frozen=True)
class Host:
    site: str
    host: str
    role: str
    profile: str
    enabled: bool
    resource: str


def eprint(message: str) -> None:
    with PRINT_LOCK:
        print(message, file=sys.stderr, flush=True)


def expand(value: str) -> str:
    return os.path.expandvars((value or "").strip())


def is_true(value: str) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def safe_name(value: str) -> str:
    return SAFE_NAME.sub("_", value).strip("._") or "unknown"


def secure_directory(path: Path) -> None:
    private_directory(path, exist_ok=False)


def protect(content: str) -> str:
    enabled = SECURITY_POLICY.redact_secrets if SECURITY_POLICY else True
    return redact_text(content, enabled)


def write_secure(path: Path, content: str) -> None:
    with secure_text_writer(path) as handle:
        handle.write(protect(content))


def load_sites(path: Path) -> dict[str, Site]:
    required = {"site", "transport", "ssh_login"}
    result: dict[str, Site] = {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        for row in reader:
            if not row.get("site") or row["site"].lstrip().startswith("#"):
                continue
            site = Site(
                name=row["site"].strip(),
                transport=(row.get("transport") or "teleport").strip().lower(),
                proxy=expand(row.get("proxy", "")),
                teleport_user=expand(row.get("teleport_user", "")),
                ssh_login=expand(row.get("ssh_login", "")),
                cluster=expand(row.get("cluster", "")),
                insecure=is_true(row.get("insecure", "false")),
                ssh_options=expand(row.get("ssh_options", "")),
                command_prefix=expand(row.get("command_prefix", "")),
            )
            if site.name in result:
                raise ValueError(f"{path}: duplicate site: {site.name}")
            if site.transport not in {"teleport", "ssh"}:
                raise ValueError(f"{path}: unsupported transport for {site.name}: {site.transport}")
            result[site.name] = site
    return result


def load_hosts(path: Path) -> list[Host]:
    required = {"site", "host", "role", "profile", "enabled"}
    result: list[Host] = []
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        for row in reader:
            if not row.get("host") or row["host"].lstrip().startswith("#"):
                continue
            result.append(
                Host(
                    site=row["site"].strip(),
                    host=row["host"].strip(),
                    role=row["role"].strip(),
                    profile=row["profile"].strip(),
                    enabled=is_true(row.get("enabled", "true")),
                    resource=(row.get("resource") or "").strip(),
                )
            )
    duplicates = sorted({item.host for item in result if sum(x.host == item.host for x in result) > 1})
    if duplicates:
        raise ValueError(f"{path}: duplicate hosts: {', '.join(duplicates)}")
    return result


def load_command_document(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data.get("profiles"), dict):
        raise ValueError(f"{path}: profiles object is required")
    return data


def profile_commands(data: dict[str, Any], profile: str, stack: Optional[list[str]] = None) -> list[dict[str, Any]]:
    profiles = data["profiles"]
    if profile not in profiles:
        raise ValueError(f"unknown command profile: {profile}")
    stack = list(stack or [])
    if profile in stack:
        raise ValueError(f"command profile inheritance loop: {' -> '.join(stack + [profile])}")
    block = profiles[profile]
    if isinstance(block, list):
        return list(block)
    if not isinstance(block, dict):
        raise ValueError(f"invalid command profile: {profile}")
    commands: list[dict[str, Any]] = []
    for parent in block.get("extends", []):
        commands.extend(profile_commands(data, parent, stack + [profile]))
    commands.extend(block.get("commands", []))
    return commands


def selected_commands(data: dict[str, Any], profile: str, level: str) -> list[dict[str, Any]]:
    allowed = {"core"} if level == "core" else {"core", "full"}
    commands = list(data.get("common", [])) + profile_commands(data, profile)
    selected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for command in commands:
        name = str(command.get("name", "")).strip()
        text = str(command.get("command", "")).strip()
        if not name or not text:
            raise ValueError(f"profile {profile}: every command requires name and command")
        if name in seen:
            raise ValueError(f"profile {profile}: duplicate command name: {name}")
        if FORBIDDEN_COMMAND.search(text):
            raise ValueError(f"profile {profile}: potentially mutating command rejected: {name}")
        for expansion in command.get("expand", []):
            template = str(expansion.get("command", ""))
            if FORBIDDEN_COMMAND.search(template):
                raise ValueError(f"profile {profile}: potentially mutating expansion rejected: {name}")
        seen.add(name)
        if str(command.get("level", "core")) in allowed:
            selected.append(command)
    return selected


def tsh_prefix(site: Site) -> list[str]:
    args = ["tsh", "--add-keys-to-agent=no"]
    if site.insecure:
        args.append("--insecure")
    if site.proxy:
        args.append(f"--proxy={site.proxy}")
    if site.teleport_user:
        args.append(f"--user={site.teleport_user}")
    return args


def run_process(args: list[str], timeout: int) -> tuple[int, str, str, float, bool]:
    started = time.monotonic()
    environment = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "LC_ALL": "C.UTF-8"}
    environment.pop("SSH_AUTH_SOCK", None)
    try:
        process = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=environment,
        )
        return process.returncode, process.stdout, process.stderr, time.monotonic() - started, False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, stdout, stderr + "\nCOMMAND TIMEOUT\n", time.monotonic() - started, True


def node_resources(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("items", "resources", "nodes"):
            if isinstance(payload.get(key), list):
                return [item for item in payload[key] if isinstance(item, dict)]
        return [payload]
    return []


def node_identity(node: dict[str, Any]) -> tuple[str, set[str]]:
    metadata = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
    spec = node.get("spec") if isinstance(node.get("spec"), dict) else {}
    labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
    target = str(metadata.get("name") or node.get("name") or spec.get("hostname") or "").strip()
    candidates = {
        str(value).strip().casefold()
        for value in (target, node.get("hostname"), spec.get("hostname"), spec.get("addr"), *labels.values())
        if value is not None and str(value).strip()
    }
    return target, candidates


def teleport_name_variants(value: str) -> set[str]:
    """Вернуть точные допустимые в Teleport варианты DNS-имени узла."""
    normalized = value.strip().casefold().rstrip(".")
    if not normalized:
        return set()
    variants = {normalized}
    if "." in normalized:
        variants.add(normalized.split(".", 1)[0])
    return variants


def discover_teleport_targets(site: Site, hosts: list[Host]) -> dict[str, str]:
    args = tsh_prefix(site) + ["ls", "--format=json"]
    if site.cluster:
        args.append(f"--cluster={site.cluster}")
    code, stdout, stderr, _, _ = run_process(args, 45)
    if code != 0:
        raise RuntimeError(f"unable to list Teleport nodes for {site.name}: {stderr or stdout}")
    nodes = node_resources(json.loads(stdout))
    indexed = [node_identity(node) for node in nodes]
    result: dict[str, str] = {}
    for host in hosts:
        lookups = teleport_name_variants(host.resource or host.host)
        matches = sorted(
            {
                identity[0]
                for identity in indexed
                if lookups.intersection(
                    {variant for candidate in identity[1] for variant in teleport_name_variants(candidate)}
                )
                and identity[0]
            }
        )
        if len(matches) == 1:
            result[host.host] = matches[0]
        elif not matches:
            raise RuntimeError(f"no Teleport resource matches {host.host} on {site.proxy}")
        else:
            raise RuntimeError(f"multiple Teleport resources match {host.host}: {', '.join(matches)}")
    return result


def remote_args(site: Site, target: str, command: str) -> list[str]:
    remote_command = f"{site.command_prefix}{command}"
    if site.transport == "teleport":
        args = tsh_prefix(site) + ["ssh", "--no-relogin"]
        if site.cluster:
            args.append(f"--cluster={site.cluster}")
        args.extend([f"{site.ssh_login}@{target}", remote_command])
        return args
    options = shlex.split(site.ssh_options)
    return ["ssh", *options, f"{site.ssh_login}@{target}", remote_command]


def parse_output(text: str, parser: str) -> Any:
    parser = parser or "text"
    if parser == "json":
        return json.loads(text)
    if parser == "lines":
        return [line.strip() for line in text.splitlines() if line.strip()]
    return text


def expansion_items(parsed: Any, id_fields: Iterable[str]) -> list[tuple[str, Any]]:
    fields = list(id_fields)
    if isinstance(parsed, list):
        result: list[tuple[str, Any]] = []
        for item in parsed:
            if isinstance(item, dict):
                value = next((item.get(field) for field in fields if item.get(field)), None)
                if value is not None:
                    result.append((str(value), item))
            elif isinstance(item, str):
                result.append((item, item))
        return result
    return []


def collect_host(
    site: Site,
    host: Host,
    target: str,
    commands: list[dict[str, Any]],
    run_dir: Path,
    timeout: int,
) -> dict[str, Any]:
    host_dir = run_dir / safe_name(host.site) / safe_name(host.host)
    raw_dir = host_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    host_dir.chmod(0o700)
    raw_dir.chmod(0o700)
    eprint(f"[{host.site}] {host.host}: start ({len(commands)} commands)")
    records: list[dict[str, Any]] = []
    entities: list[dict[str, Any]] = []
    required_errors = 0
    optional_errors = 0

    for index, definition in enumerate(commands, start=1):
        name = str(definition["name"])
        command = str(definition["command"])
        optional = bool(definition.get("optional", False))
        started = dt.datetime.now(dt.timezone.utc).isoformat()
        code, stdout, stderr, elapsed, timed_out = run_process(remote_args(site, target, command), timeout)
        output_path = raw_dir / f"{index:02d}-{safe_name(name)}.txt"
        content = stdout
        if stderr:
            content += ("\n" if content and not content.endswith("\n") else "") + "--- STDERR ---\n" + stderr
        content = protect(content)
        write_secure(output_path, content)
        parsed: Any = None
        parse_error = ""
        if code == 0:
            try:
                parsed = parse_output(stdout, str(definition.get("parser", "text")))
            except (json.JSONDecodeError, ValueError) as exc:
                parse_error = str(exc)
                code = 65
        if code != 0:
            if optional:
                optional_errors += 1
            else:
                required_errors += 1
        record: dict[str, Any] = {
            "name": name,
            "command": command,
            "optional": optional,
            "started_utc": started,
            "elapsed_seconds": round(elapsed, 3),
            "exit_code": code,
            "timed_out": timed_out,
            "parse_error": parse_error,
            "output": str(output_path.relative_to(run_dir)),
            "sha256": hashlib.sha256(content.encode()).hexdigest(),
        }
        if code == 0 and definition.get("entity"):
            entities.append({"entity": definition["entity"], "command": name, "items": parsed})

        expansions: list[dict[str, Any]] = []
        if code == 0 and definition.get("expand"):
            for expansion in definition["expand"]:
                items = expansion_items(parsed, expansion.get("id_fields", ["ID", "id", "UUID", "uuid"]))
                maximum = int(expansion.get("max_items", 10000))
                for item_number, (identifier, source_item) in enumerate(items[:maximum], start=1):
                    expanded_command = str(expansion["command"]).format(id=shlex.quote(identifier))
                    expanded_name = str(expansion.get("name", "detail"))
                    exp_code, exp_stdout, exp_stderr, exp_elapsed, exp_timeout = run_process(
                        remote_args(site, target, expanded_command), timeout
                    )
                    exp_content = exp_stdout
                    if exp_stderr:
                        exp_content += ("\n" if exp_content and not exp_content.endswith("\n") else "") + "--- STDERR ---\n" + exp_stderr
                    exp_dir = raw_dir / f"{index:02d}-{safe_name(name)}-details"
                    exp_path = exp_dir / f"{item_number:05d}-{safe_name(identifier)}-{safe_name(expanded_name)}.txt"
                    exp_content = protect(exp_content)
                    write_secure(exp_path, exp_content)
                    exp_parsed: Any = None
                    exp_parse_error = ""
                    if exp_code == 0:
                        try:
                            exp_parsed = parse_output(exp_stdout, str(expansion.get("parser", "text")))
                        except (json.JSONDecodeError, ValueError) as exc:
                            exp_parse_error = str(exc)
                            exp_code = 65
                    exp_optional = bool(expansion.get("optional", optional))
                    if exp_code != 0:
                        if exp_optional:
                            optional_errors += 1
                        else:
                            required_errors += 1
                    expansions.append(
                        {
                            "name": expanded_name,
                            "identifier": identifier,
                            "source_item": source_item,
                            "command": expanded_command,
                            "exit_code": exp_code,
                            "elapsed_seconds": round(exp_elapsed, 3),
                            "timed_out": exp_timeout,
                            "parse_error": exp_parse_error,
                            "output": str(exp_path.relative_to(run_dir)),
                            "sha256": hashlib.sha256(exp_content.encode()).hexdigest(),
                            "parsed": exp_parsed if exp_code == 0 else None,
                        }
                    )
        if expansions:
            record["expanded"] = expansions
        records.append(record)

    metadata = {
        "site": host.site,
        "host": host.host,
        "role": host.role,
        "profile": host.profile,
        "transport": site.transport,
        "target": target,
        "success": required_errors == 0,
        "required_errors": required_errors,
        "optional_errors": optional_errors,
        "commands": records,
        "entities": entities,
    }
    write_secure(host_dir / "metadata.json", json.dumps(metadata, ensure_ascii=False, indent=2) + "\n")
    eprint(
        f"[{host.site}] {host.host}: done, required errors={required_errors}, "
        f"optional/unsupported={optional_errors}"
    )
    return metadata


def create_inventory(results: list[dict[str, Any]], generated: str) -> dict[str, Any]:
    entities: dict[str, list[dict[str, Any]]] = {}
    hosts: list[dict[str, Any]] = []
    for result in results:
        hosts.append(
            {
                key: result[key]
                for key in ("site", "host", "role", "profile", "transport", "target", "success", "required_errors", "optional_errors")
            }
        )
        for entity in result.get("entities", []):
            entities.setdefault(str(entity["entity"]), []).append(
                {"site": result["site"], "collector_host": result["host"], "items": entity["items"]}
            )
        for command in result.get("commands", []):
            for expansion in command.get("expanded", []):
                if expansion.get("parsed") is not None:
                    entity_name = f"{command['name']}_{expansion['name']}"
                    entities.setdefault(entity_name, []).append(
                        {
                            "site": result["site"],
                            "collector_host": result["host"],
                            "identifier": expansion["identifier"],
                            "item": expansion["parsed"],
                        }
                    )
    return {"generated": generated, "hosts": hosts, "entities": entities}


def validate_configuration(sites: dict[str, Site], hosts: list[Host], command_data: dict[str, Any]) -> None:
    if not sites:
        raise ValueError("no sites configured")
    if not hosts:
        raise ValueError("no hosts configured")
    for host in hosts:
        if host.site not in sites:
            raise ValueError(f"host {host.host}: unknown site {host.site}")
        selected_commands(command_data, host.profile, "full")
    for site in sites.values():
        if not site.ssh_login or PLACEHOLDER.search(site.ssh_login):
            raise ValueError(f"site {site.name}: ssh_login is empty or still a placeholder")
        if site.transport == "teleport":
            if not site.proxy or PLACEHOLDER.search(site.proxy):
                raise ValueError(f"site {site.name}: proxy is empty or still a placeholder")
            if not site.teleport_user or PLACEHOLDER.search(site.teleport_user):
                raise ValueError(f"site {site.name}: teleport_user is empty or still a placeholder")


def login(sites: dict[str, Site]) -> int:
    if shutil.which("tsh") is None:
        eprint("ERROR: tsh was not found")
        return 2
    result = 0
    seen: set[tuple[str, str, str]] = set()
    for site in sites.values():
        if site.transport != "teleport":
            continue
        key = (site.proxy, site.teleport_user, site.cluster)
        if key in seen:
            continue
        seen.add(key)
        args = tsh_prefix(site) + ["login"]
        if site.cluster:
            args.append(f"--cluster={site.cluster}")
        print(f"[{site.name}] Teleport login: {site.proxy}")
        result |= subprocess.run(args, check=False).returncode
    return 0 if result == 0 else 1


def unique_run_directory(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root.chmod(0o700)
    while True:
        stamp = dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S-%f")
        candidate = root / stamp
        try:
            secure_directory(candidate)
            return candidate
        except FileExistsError:
            time.sleep(0.001)


def main() -> int:
    global SECURITY_POLICY
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sites", type=Path, default=SCRIPT_DIR / "config/sites.csv")
    parser.add_argument("--hosts", type=Path, default=SCRIPT_DIR / "config/hosts.csv")
    parser.add_argument("--commands", type=Path, default=SCRIPT_DIR / "config/commands.json")
    parser.add_argument("--security", type=Path, default=SCRIPT_DIR / "config/security.json")
    subparsers = parser.add_subparsers(dest="action", required=True)
    subparsers.add_parser("validate")
    subparsers.add_parser("login")
    collect = subparsers.add_parser("collect")
    collect.add_argument("--level", choices=("core", "full"), default="core")
    collect.add_argument("--site")
    collect.add_argument("--host")
    collect.add_argument("--role")
    collect.add_argument("--workers", type=int, default=4)
    collect.add_argument("--command-timeout", type=int, default=120)
    collect.add_argument("--output", type=Path, default=SCRIPT_DIR / "openstack-collection")
    args = parser.parse_args()

    try:
        sites = load_sites(args.sites)
        hosts = load_hosts(args.hosts)
        command_data = load_command_document(args.commands)
        SECURITY_POLICY = load_security_policy(args.security)
        validate_configuration(sites, hosts, command_data)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        eprint(f"ERROR: {exc}")
        return 2

    if args.action == "validate":
        print(f"OK: {len(sites)} sites, {len(hosts)} hosts")
        return 0
    if args.action == "login":
        return login(sites)

    selected_hosts = [host for host in hosts if host.enabled]
    if args.site:
        selected_hosts = [host for host in selected_hosts if host.site == args.site]
    if args.host:
        selected_hosts = [host for host in selected_hosts if host.host == args.host]
    if args.role:
        selected_hosts = [host for host in selected_hosts if host.role == args.role]
    if not selected_hosts:
        eprint("ERROR: no enabled hosts match the filters")
        return 2
    if args.workers < 1 or args.command_timeout < 1:
        eprint("ERROR: workers and command-timeout must be positive")
        return 2
    if any(sites[host.site].transport == "teleport" for host in selected_hosts) and shutil.which("tsh") is None:
        eprint("ERROR: tsh was not found")
        return 2
    if any(sites[host.site].transport == "ssh" for host in selected_hosts) and shutil.which("ssh") is None:
        eprint("ERROR: ssh was not found")
        return 2

    try:
        targets: dict[str, str] = {}
        for site_name in sorted({host.site for host in selected_hosts}):
            site = sites[site_name]
            site_hosts = [host for host in selected_hosts if host.site == site_name]
            if site.transport == "teleport":
                targets.update(discover_teleport_targets(site, site_hosts))
            else:
                targets.update({host.host: host.resource or host.host for host in site_hosts})
    except (RuntimeError, json.JSONDecodeError) as exc:
        eprint(f"ERROR: {exc}")
        return 2

    run_dir = unique_run_directory(args.output.resolve())
    generated = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    run_config = {
        "generated": generated,
        "level": args.level,
        "filters": {"site": args.site, "host": args.host, "role": args.role},
        "workers": args.workers,
        "command_timeout": args.command_timeout,
        "sites_file": str(args.sites.resolve()),
        "hosts_file": str(args.hosts.resolve()),
        "commands_file": str(args.commands.resolve()),
    }
    write_secure(run_dir / "run-config.json", json.dumps(run_config, ensure_ascii=False, indent=2) + "\n")

    results: list[dict[str, Any]] = []
    future_map: dict[concurrent.futures.Future[dict[str, Any]], Host] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(args.workers, len(selected_hosts))) as executor:
        for host in selected_hosts:
            commands = selected_commands(command_data, host.profile, args.level)
            future = executor.submit(
                collect_host,
                sites[host.site],
                host,
                targets[host.host],
                commands,
                run_dir,
                args.command_timeout,
            )
            future_map[future] = host
        for future in concurrent.futures.as_completed(future_map):
            host = future_map[future]
            try:
                results.append(future.result())
            except Exception as exc:  # keep other hosts collecting
                eprint(f"[{host.site}] {host.host}: FATAL: {exc}")
                results.append(
                    {
                        "site": host.site,
                        "host": host.host,
                        "role": host.role,
                        "profile": host.profile,
                        "transport": sites[host.site].transport,
                        "target": targets.get(host.host, ""),
                        "success": False,
                        "required_errors": 1,
                        "optional_errors": 0,
                        "fatal_error": str(exc),
                        "commands": [],
                        "entities": [],
                    }
                )

    results.sort(key=lambda item: (item["site"], item["host"]))
    summary = {
        "generated": generated,
        "run_directory": str(run_dir),
        "hosts_total": len(results),
        "hosts_with_errors": sum(not item["success"] for item in results),
        "hosts": results,
    }
    inventory = create_inventory(results, generated)
    vm_topology = build_vm_topology(results, generated)
    inventory["virtual_machine_topology"] = {
        "virtual_machines": len(vm_topology["virtual_machines"]),
        "segments": len(vm_topology["segments"]),
        "shared_segments": len(vm_topology["shared_segments"]),
        "inventory_file": "vm-inventory.json",
        "diagram_file": "vm-connections.drawio",
    }
    write_secure(run_dir / "summary.json", json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    write_secure(run_dir / "inventory.json", json.dumps(inventory, ensure_ascii=False, indent=2) + "\n")
    write_secure(run_dir / "vm-inventory.json", json.dumps(vm_topology, ensure_ascii=False, indent=2) + "\n")
    write_secure(run_dir / "vm-connections.drawio", render_drawio(vm_topology))
    csv_buffer = io.StringIO(newline="")
    csv_writer = csv.writer(csv_buffer)
    csv_writer.writerow(["site", "host", "role", "profile", "transport", "success", "required_errors", "optional_errors"])
    for item in results:
        csv_writer.writerow(
            [
                item[key]
                for key in ("site", "host", "role", "profile", "transport", "success", "required_errors", "optional_errors")
            ]
        )
    write_secure(run_dir / "summary.csv", csv_buffer.getvalue())
    assert SECURITY_POLICY is not None
    try:
        result_path = encrypt_run_directory(run_dir, SECURITY_POLICY)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        eprint(f"ERROR: results remain protected but unarchived in {run_dir}: {exc}")
        return 5
    print(result_path)
    print(f"Hosts: {len(results)}, hosts with errors: {summary['hosts_with_errors']}")
    return 1 if summary["hosts_with_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
