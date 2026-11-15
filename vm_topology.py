"""Нормализовать сведения о ВМ и построить схему сетевых подключений draw.io."""

from __future__ import annotations

import datetime as dt
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Any, Iterable


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _field(item: dict[str, Any], *names: str) -> Any:
    wanted = {name.casefold().replace("_", " ") for name in names}
    for key, value in item.items():
        normalized = str(key).casefold().replace("_", " ")
        if normalized in wanted:
            return value
    return None


def parse_key_value(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip():
            result[key.strip().casefold().replace(" ", "_")] = value.strip()
    return result


def parse_domiflist(text: str) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    in_rows = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if set(stripped) <= {"-", " "}:
            in_rows = True
            continue
        if not in_rows or stripped.casefold().startswith("interface"):
            continue
        columns = re.split(r"\s{2,}", stripped)
        if len(columns) >= 5:
            result.append(
                {
                    "target": columns[0],
                    "type": columns[1],
                    "source": columns[2],
                    "model": columns[3],
                    "mac": columns[4].lower(),
                }
            )
    return result


def parse_domifaddr(text: str) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    in_rows = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if set(stripped) <= {"-", " "}:
            in_rows = True
            continue
        if not in_rows or stripped.casefold().startswith("name"):
            continue
        columns = re.split(r"\s{2,}", stripped)
        if len(columns) >= 4:
            result.append(
                {
                    "target": columns[0],
                    "mac": columns[1].lower(),
                    "protocol": columns[2],
                    "address": columns[3],
                }
            )
    return result


def parse_domain_xml(text: str) -> dict[str, Any]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}

    result: dict[str, Any] = {
        "domain_name": root.findtext("name") or "",
        "uuid": root.findtext("uuid") or "",
        "interfaces": [],
    }
    metadata = root.find("metadata")
    if metadata is not None:
        for node in metadata.iter():
            name = _local_name(node.tag)
            value = (node.text or "").strip()
            if name in {"name", "project", "user", "flavor", "root"}:
                if name == "name" and value:
                    result["display_name"] = value
                elif name in {"project", "user"}:
                    result[name] = value
                    result[f"{name}_id"] = node.attrib.get("uuid", "")
                elif name == "flavor":
                    result["flavor"] = node.attrib.get("name", value)
                elif name == "root":
                    result["image_id"] = node.attrib.get("uuid", "")

    devices = root.find("devices")
    if devices is not None:
        for interface in devices.findall("interface"):
            source = interface.find("source")
            target = interface.find("target")
            mac = interface.find("mac")
            model = interface.find("model")
            parameters = interface.find("virtualport/parameters")
            source_value = ""
            source_kind = ""
            if source is not None:
                for candidate in ("network", "bridge", "dev", "address"):
                    if source.attrib.get(candidate):
                        source_kind = candidate
                        source_value = source.attrib[candidate]
                        break
            result["interfaces"].append(
                {
                    "target": target.attrib.get("dev", "") if target is not None else "",
                    "mac": mac.attrib.get("address", "").lower() if mac is not None else "",
                    "model": model.attrib.get("type", "") if model is not None else "",
                    "source_kind": source_kind,
                    "source": source_value,
                    "port_id": parameters.attrib.get("interfaceid", "") if parameters is not None else "",
                }
            )
    return result


def parse_ovsdb_rows(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    headings = payload.get("headings")
    rows = payload.get("data")
    if not isinstance(headings, list) or not isinstance(rows, list):
        return []

    def decode(value: Any) -> Any:
        if isinstance(value, list) and len(value) == 2 and value[0] == "map" and isinstance(value[1], list):
            return {str(decode(pair[0])): decode(pair[1]) for pair in value[1] if isinstance(pair, list) and len(pair) == 2}
        if isinstance(value, list) and len(value) == 2 and value[0] == "set" and isinstance(value[1], list):
            return [decode(item) for item in value[1]]
        if isinstance(value, list) and len(value) == 2 and value[0] in {"uuid", "named-uuid"}:
            return value[1]
        return value

    return [dict(zip(headings, (decode(value) for value in row))) for row in rows if isinstance(row, list)]


def _commands(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(command.get("name")): command for command in result.get("commands", [])}


def _expansions(command: dict[str, Any]) -> dict[str, dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = defaultdict(dict)
    for item in command.get("expanded", []):
        if item.get("exit_code") == 0:
            grouped[str(item.get("identifier"))][str(item.get("name"))] = item.get("parsed")
    return grouped


def _entity_items(results: Iterable[dict[str, Any]], entity_name: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for result in results:
        for entity in result.get("entities", []):
            if entity.get("entity") == entity_name and isinstance(entity.get("items"), list):
                items.extend(item for item in entity["items"] if isinstance(item, dict))
    return items


def _entity_payloads(result: dict[str, Any], entity_name: str) -> list[Any]:
    return [entity.get("items") for entity in result.get("entities", []) if entity.get("entity") == entity_name]


def _ovs_context(result: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    interfaces_by_port_id: dict[str, dict[str, Any]] = {}
    ports_by_name: dict[str, dict[str, Any]] = {}
    for payload in _entity_payloads(result, "ovs_interfaces"):
        for row in parse_ovsdb_rows(payload):
            external_ids = row.get("external_ids") if isinstance(row.get("external_ids"), dict) else {}
            port_id = str(external_ids.get("iface-id") or "")
            if port_id:
                interfaces_by_port_id[port_id] = row
    for payload in _entity_payloads(result, "ovs_ports"):
        for row in parse_ovsdb_rows(payload):
            name = str(row.get("name") or "")
            if name:
                ports_by_name[name] = row
    return interfaces_by_port_id, ports_by_name


def _single_ovs_tag(value: Any) -> str:
    if isinstance(value, list):
        if len(value) == 1:
            return str(value[0])
        return ""
    if value is None or value == "":
        return ""
    return str(value)


def _resolve_port_id(interface: dict[str, Any], port_ids: Iterable[str]) -> str:
    available = set(port_ids)
    explicit = str(interface.get("port_id") or "")
    if explicit in available:
        return explicit
    tokens: set[str] = set()
    for value in (interface.get("source"), interface.get("target")):
        candidate = str(value or "")
        candidate = re.sub(r"^(?:qbr|qvb|qvo|tap|vhu)", "", candidate, flags=re.I)
        if len(candidate) >= 8:
            tokens.add(candidate.casefold())
    matches = {
        port_id
        for port_id in available
        if any(port_id.casefold().startswith(token) for token in tokens)
    }
    return next(iter(matches)) if len(matches) == 1 else explicit


def build_vm_topology(results: list[dict[str, Any]], generated: str) -> dict[str, Any]:
    networks: dict[str, dict[str, Any]] = {}
    for item in _entity_items(results, "openstack_networks"):
        identifier = str(_field(item, "ID", "id") or "")
        if identifier:
            networks[identifier] = {"id": identifier, "name": str(_field(item, "Name", "name") or identifier)}

    ports: dict[str, dict[str, Any]] = {}
    for item in _entity_items(results, "openstack_ports"):
        identifier = str(_field(item, "ID", "id") or "")
        if identifier:
            ports[identifier] = {
                "id": identifier,
                "network_id": str(_field(item, "Network", "Network ID", "network_id") or ""),
                "device_id": str(_field(item, "Device ID", "device_id") or ""),
                "mac": str(_field(item, "MAC Address", "mac_address") or "").lower(),
                "fixed_ips": _field(item, "Fixed IP Addresses", "fixed_ips") or [],
                "security_groups": _field(item, "Security Group IDs", "security_groups") or [],
            }

    vms: list[dict[str, Any]] = []
    for result in results:
        command = _commands(result).get("libvirt_vm_ids")
        if not command:
            continue
        ovs_interfaces, ovs_ports = _ovs_context(result)
        for vm_id, details in _expansions(command).items():
            dominfo = parse_key_value(str(details.get("dominfo") or ""))
            domain = parse_domain_xml(str(details.get("domain_xml") or ""))
            interfaces = domain.get("interfaces") or parse_domiflist(str(details.get("interfaces") or ""))
            addresses = parse_domifaddr(str(details.get("interface_addresses") or ""))
            addresses_by_mac: dict[str, list[str]] = defaultdict(list)
            for address in addresses:
                addresses_by_mac[address.get("mac", "")].append(address.get("address", ""))
            normalized_interfaces: list[dict[str, Any]] = []
            for interface in interfaces:
                port_id = _resolve_port_id(interface, set(ports) | set(ovs_interfaces))
                port = ports.get(port_id, {})
                network_id = str(port.get("network_id") or "")
                source = str(interface.get("source") or "unknown")
                ovs_interface = ovs_interfaces.get(port_id, {})
                ovs_name = str(ovs_interface.get("name") or "")
                ovs_port = ovs_ports.get(ovs_name, {})
                ovs_tag = _single_ovs_tag(ovs_port.get("tag"))
                if network_id:
                    segment_id = f"network:{network_id}"
                    segment_name = networks.get(network_id, {}).get("name", network_id)
                    segment_kind = "openstack_network"
                    confidence = "confirmed"
                elif ovs_tag:
                    segment_id = f"local-vlan:{result['site']}:{result['host']}:{ovs_tag}"
                    segment_name = f"local VLAN {ovs_tag} ({result['host']})"
                    segment_kind = "ovs_local_vlan"
                    confidence = "inferred"
                else:
                    attachment = port_id or source
                    segment_id = f"attachment:{result['site']}:{result['host']}:{attachment}"
                    segment_name = f"{source} ({result['host']})"
                    segment_kind = "observed_fabric"
                    confidence = "inferred"
                mac = str(interface.get("mac") or port.get("mac") or "").lower()
                normalized_interfaces.append(
                    {
                        **interface,
                        "port_id": port_id,
                        "network_id": network_id,
                        "ovs_interface": ovs_name,
                        "ovs_local_vlan": ovs_tag,
                        "segment_id": segment_id,
                        "segment_name": segment_name,
                        "segment_kind": segment_kind,
                        "confidence": confidence,
                        "addresses": addresses_by_mac.get(mac, []),
                        "fixed_ips": port.get("fixed_ips", []),
                        "security_groups": port.get("security_groups", []),
                    }
                )
            vms.append(
                {
                    "id": vm_id,
                    "name": domain.get("display_name") or dominfo.get("name") or domain.get("domain_name") or vm_id,
                    "domain_name": domain.get("domain_name") or dominfo.get("name", ""),
                    "site": result["site"],
                    "compute_host": result["host"],
                    "state": dominfo.get("state", "unknown"),
                    "project": domain.get("project", ""),
                    "project_id": domain.get("project_id", ""),
                    "user": domain.get("user", ""),
                    "user_id": domain.get("user_id", ""),
                    "flavor": domain.get("flavor", ""),
                    "image_id": domain.get("image_id", ""),
                    "interfaces": normalized_interfaces,
                }
            )

    segments: dict[str, dict[str, Any]] = {}
    for vm in vms:
        for interface in vm["interfaces"]:
            segment = segments.setdefault(
                interface["segment_id"],
                {
                    "id": interface["segment_id"],
                    "name": interface["segment_name"],
                    "kind": interface["segment_kind"],
                    "confidence": interface["confidence"],
                    "vm_ids": [],
                },
            )
            if vm["id"] not in segment["vm_ids"]:
                segment["vm_ids"].append(vm["id"])

    shared_segments = [
        {**segment, "vm_ids": sorted(segment["vm_ids"]), "vm_count": len(segment["vm_ids"])}
        for segment in segments.values()
        if len(segment["vm_ids"]) > 1
    ]
    return {
        "generated": generated,
        "interpretation": (
            "Edges represent attachment to a shared virtual network. Confirmed edges use Neutron network data; "
            "inferred edges only show attachment to the same observed switching fabric and do not prove permitted reachability."
        ),
        "virtual_machines": sorted(vms, key=lambda item: (item["site"], item["compute_host"], item["name"])),
        "segments": sorted(segments.values(), key=lambda item: (item["kind"], item["name"])),
        "shared_segments": sorted(shared_segments, key=lambda item: (item["kind"], item["name"])),
    }


def _cell(container: ET.Element, identifier: str, value: str = "", style: str = "", **attributes: str) -> ET.Element:
    return ET.SubElement(container, "mxCell", {"id": identifier, "value": value, "style": style, **attributes})


def _vertex(parent: ET.Element, identifier: str, value: str, x: float, y: float, width: float, height: float, style: str) -> None:
    cell = _cell(parent, identifier, value, style, vertex="1", parent="1")
    ET.SubElement(cell, "mxGeometry", {"x": str(x), "y": str(y), "width": str(width), "height": str(height), "as": "geometry"})


def _edge(parent: ET.Element, identifier: str, source: str, target: str, inferred: bool) -> None:
    style = "edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;endArrow=none;strokeWidth=1;"
    if inferred:
        style += "dashed=1;strokeColor=#999999;"
    else:
        style += "strokeColor=#2E7D32;"
    cell = _cell(parent, identifier, "", style, edge="1", parent="1", source=source, target=target)
    ET.SubElement(cell, "mxGeometry", {"relative": "1", "as": "geometry"})


def _diagram_page(name: str, title: str, vms: list[dict[str, Any]], segment_lookup: dict[str, dict[str, Any]]) -> ET.Element:
    diagram = ET.Element("diagram", {"id": re.sub(r"[^A-Za-z0-9]", "", name)[:32] or "page", "name": name})
    model = ET.SubElement(
        diagram,
        "mxGraphModel",
        {
            "dx": "1600",
            "dy": "1000",
            "grid": "1",
            "gridSize": "10",
            "page": "1",
            "pageScale": "1",
            "pageWidth": "2339",
            "pageHeight": "1654",
            "background": "#FFFFFF",
        },
    )
    root = ET.SubElement(model, "root")
    _cell(root, "0")
    _cell(root, "1", parent="0")
    _vertex(root, "title", title, 20, 20, 1500, 45, "text;html=1;fontSize=22;fontStyle=1;align=left;verticalAlign=middle;")
    _vertex(
        root,
        "note",
        "Сплошная линия - подтверждённая сеть Neutron. Пунктир - наблюдаемое подключение к switching fabric, без доказательства разрешённой связности.",
        20,
        70,
        1500,
        45,
        "rounded=1;whiteSpace=wrap;html=1;fillColor=#FFF2CC;strokeColor=#D6B656;fontSize=12;align=left;spacingLeft=10;",
    )

    used_segments = sorted(
        {interface["segment_id"] for vm in vms for interface in vm.get("interfaces", [])},
        key=lambda item: segment_lookup.get(item, {}).get("name", item),
    )
    segment_cells: dict[str, str] = {}
    for index, segment_id in enumerate(used_segments):
        segment = segment_lookup.get(segment_id, {"name": segment_id, "kind": "observed_fabric"})
        cell_id = f"segment-{index}"
        segment_cells[segment_id] = cell_id
        confirmed = segment.get("kind") == "openstack_network"
        style = (
            "rounded=1;whiteSpace=wrap;html=1;fillColor=#D5E8D4;strokeColor=#82B366;fontStyle=1;"
            if confirmed
            else "rounded=1;whiteSpace=wrap;html=1;fillColor=#F5F5F5;strokeColor=#999999;dashed=1;fontStyle=1;"
        )
        _vertex(root, cell_id, str(segment.get("name", segment_id)), 20, 140 + index * 80, 260, 55, style)

    hosts: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for vm in vms:
        hosts[vm["compute_host"]].append(vm)
    vm_cells: dict[str, str] = {}
    column_width = 270
    for host_index, (host, host_vms) in enumerate(sorted(hosts.items())):
        x = 330 + (host_index % 6) * column_width
        band = host_index // 6
        y = 140 + band * 700
        _vertex(root, f"host-{host_index}", host, x, y, 240, 42, "rounded=1;whiteSpace=wrap;html=1;fillColor=#DAE8FC;strokeColor=#6C8EBF;fontStyle=1;")
        for vm_index, vm in enumerate(host_vms):
            vm_cell = f"vm-{host_index}-{vm_index}"
            vm_cells[vm["id"]] = vm_cell
            label = vm["name"]
            details = [vm.get("project", ""), vm.get("state", "")]
            details = [item for item in details if item]
            if details:
                label += "\n" + " | ".join(details)
            _vertex(root, vm_cell, label, x, y + 55 + vm_index * 74, 240, 58, "rounded=1;whiteSpace=wrap;html=1;fillColor=#E1D5E7;strokeColor=#9673A6;fontSize=11;")

    edge_index = 0
    for vm in vms:
        for interface in vm.get("interfaces", []):
            source = vm_cells.get(vm["id"])
            target = segment_cells.get(interface["segment_id"])
            if source and target:
                _edge(root, f"edge-{edge_index}", source, target, interface.get("confidence") != "confirmed")
                edge_index += 1
    return diagram


def _overview_page(topology: dict[str, Any]) -> ET.Element:
    diagram = ET.Element("diagram", {"id": "overview", "name": "Обзор"})
    model = ET.SubElement(
        diagram,
        "mxGraphModel",
        {"dx": "1600", "dy": "1000", "grid": "1", "gridSize": "10", "page": "1", "pageScale": "1", "pageWidth": "2339", "pageHeight": "1654", "background": "#FFFFFF"},
    )
    root = ET.SubElement(model, "root")
    _cell(root, "0")
    _cell(root, "1", parent="0")
    vms = topology.get("virtual_machines", [])
    _vertex(root, "title", "Связи виртуальных машин - обзор", 20, 20, 1500, 50, "text;html=1;fontSize=24;fontStyle=1;align=left;")
    _vertex(
        root,
        "method",
        "Линии на последующих листах показывают подключение ВМ к общему виртуальному сегменту. Сплошная линия подтверждена Neutron API. Пунктир основан на OVS local VLAN одного гипервизора и не доказывает разрешённую L3/L4-связность.",
        20,
        80,
        1500,
        70,
        "rounded=1;whiteSpace=wrap;html=1;fillColor=#FFF2CC;strokeColor=#D6B656;fontSize=13;align=left;spacingLeft=10;",
    )
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for vm in vms:
        grouped[str(vm.get("site", "UNKNOWN"))].append(vm)
    for index, (site, items) in enumerate(sorted(grouped.items())):
        hosts = {item.get("compute_host") for item in items}
        projects = {item.get("project") for item in items if item.get("project")}
        segments = {interface.get("segment_id") for item in items for interface in item.get("interfaces", [])}
        label = f"{site}\nВМ: {len(items)} | узлов: {len(hosts)}\nпроектов: {len(projects)} | сегментов: {len(segments)}"
        x = 40 + (index % 3) * 430
        y = 190 + (index // 3) * 180
        _vertex(root, f"site-{index}", label, x, y, 380, 120, "rounded=1;whiteSpace=wrap;html=1;fillColor=#DAE8FC;strokeColor=#6C8EBF;fontSize=16;fontStyle=1;")
    return diagram


def render_drawio(topology: dict[str, Any]) -> str:
    generated = topology.get("generated") or dt.datetime.now().astimezone().isoformat(timespec="seconds")
    document = ET.Element("mxfile", {"host": "app.diagrams.net", "modified": str(generated), "agent": "openstack-collector", "version": "24.7.17"})
    vms = topology.get("virtual_machines", [])
    segment_lookup = {segment["id"]: segment for segment in topology.get("segments", [])}
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for vm in vms:
        host = vm.get("compute_host", "")
        match = re.search(r"openstack-int-([a-z]+)", host, re.I)
        cluster = match.group(1).upper() if match else "CORE"
        grouped[(vm.get("site", "UNKNOWN"), cluster)].append(vm)
    if not grouped:
        document.append(_diagram_page("ВМ", "Связи виртуальных машин - данных нет", [], segment_lookup))
    else:
        document.append(_overview_page(topology))
        for (site, cluster), items in sorted(grouped.items()):
            hosts = sorted({item["compute_host"] for item in items})
            for page_index in range(0, len(hosts), 6):
                selected_hosts = set(hosts[page_index : page_index + 6])
                selected = [item for item in items if item["compute_host"] in selected_hosts]
                suffix = page_index // 6 + 1
                page_name = f"{site} {cluster} {suffix}"
                title = f"Связи виртуальных машин - {site} - {cluster} - лист {suffix}"
                document.append(_diagram_page(page_name[:31], title, selected, segment_lookup))
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(document, encoding="unicode") + "\n"
