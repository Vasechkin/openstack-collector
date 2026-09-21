from __future__ import annotations

import json
import unittest
import unittest.mock

import openstack_collector as collector
import vm_topology


class CollectorTests(unittest.TestCase):
    def test_profile_inheritance_and_levels(self) -> None:
        document = {
            "common": [{"name": "common", "command": "hostname", "level": "core"}],
            "profiles": {
                "base": {"commands": [{"name": "base", "command": "uname -a", "level": "core"}]},
                "child": {
                    "extends": ["base"],
                    "commands": [{"name": "full", "command": "ip -j address show", "level": "full"}],
                },
            },
        }
        self.assertEqual(
            [item["name"] for item in collector.selected_commands(document, "child", "core")],
            ["common", "base"],
        )
        self.assertEqual(
            [item["name"] for item in collector.selected_commands(document, "child", "full")],
            ["common", "base", "full"],
        )

    def test_mutating_command_is_rejected(self) -> None:
        document = {
            "profiles": {
                "unsafe": {"commands": [{"name": "bad", "command": "sudo -n reboot", "level": "core"}]}
            }
        }
        with self.assertRaises(ValueError):
            collector.selected_commands(document, "unsafe", "core")

    def test_expansion_identifiers_from_json_and_lines(self) -> None:
        rows = [{"ID": "vm-one", "Name": "example"}, {"id": "vm-two"}]
        self.assertEqual(
            [item[0] for item in collector.expansion_items(rows, ["ID", "id"])],
            ["vm-one", "vm-two"],
        )
        self.assertEqual(
            [item[0] for item in collector.expansion_items(["vm-one", "vm-two"], ["ID"])],
            ["vm-one", "vm-two"],
        )

    def test_teleport_node_identity_uses_labels(self) -> None:
        target, candidates = collector.node_identity(
            {
                "metadata": {"name": "00000000-0000-4000-8000-000000000000", "labels": {"host": "node.example.invalid"}},
                "spec": {"hostname": "node.example.invalid"},
            }
        )
        self.assertEqual(target, "00000000-0000-4000-8000-000000000000")
        self.assertIn("node.example.invalid", candidates)

    def test_teleport_target_matches_short_name_for_fqdn(self) -> None:
        site = collector.Site("SITE-A", "teleport", "proxy", "user", "login", "", False, "", "")
        host = collector.Host("SITE-A", "openstack-int-05.tch.ru", "compute", "profile", True, "")
        payload = json.dumps([{ "metadata": {"name": "teleport-node", "labels": {"hostname": "openstack-int-05"}}}])
        with unittest.mock.patch.object(collector, "run_process", return_value=(0, payload, "", 0.0, False)):
            self.assertEqual(collector.discover_teleport_targets(site, [host]), {host.host: "teleport-node"})

    def test_teleport_target_rejects_ambiguous_short_name(self) -> None:
        site = collector.Site("SITE-A", "teleport", "proxy", "user", "login", "", False, "", "")
        host = collector.Host("SITE-A", "openstack-int-05.tch.ru", "compute", "profile", True, "")
        payload = json.dumps([
            {"metadata": {"name": "teleport-node-a", "labels": {"hostname": "openstack-int-05"}}},
            {"metadata": {"name": "teleport-node-b", "labels": {"hostname": "openstack-int-05.other"}}},
        ])
        with unittest.mock.patch.object(collector, "run_process", return_value=(0, payload, "", 0.0, False)):
            with self.assertRaisesRegex(RuntimeError, "multiple Teleport resources"):
                collector.discover_teleport_targets(site, [host])

    def test_libvirt_xml_is_normalized_for_vm_topology(self) -> None:
        payload = """<domain type='kvm'>
          <name>instance-00000001</name>
          <uuid>11111111-1111-4111-8111-111111111111</uuid>
          <metadata>
            <nova:instance xmlns:nova='http://openstack.org/xmlns/libvirt/nova/1.1'>
              <nova:name>example-vm</nova:name>
              <nova:flavor name='m1.small'/>
              <nova:owner>
                <nova:user uuid='user-id'>example-user</nova:user>
                <nova:project uuid='project-id'>example-project</nova:project>
              </nova:owner>
            </nova:instance>
          </metadata>
          <devices>
            <interface type='bridge'>
              <mac address='fa:16:3e:00:00:01'/>
              <source bridge='br-int'/>
              <target dev='tap-example'/>
              <model type='virtio'/>
              <virtualport type='openvswitch'><parameters interfaceid='port-id'/></virtualport>
            </interface>
          </devices>
        </domain>"""
        result = vm_topology.parse_domain_xml(payload)
        self.assertEqual(result["display_name"], "example-vm")
        self.assertEqual(result["project"], "example-project")
        self.assertEqual(result["flavor"], "m1.small")
        self.assertEqual(result["interfaces"][0]["port_id"], "port-id")

    def test_topology_uses_shared_network_instead_of_direct_vm_edges(self) -> None:
        xml = """<domain><name>{name}</name><uuid>{uuid}</uuid><devices><interface type='bridge'>
          <mac address='{mac}'/><source bridge='br-int'/><target dev='{target}'/>
          <virtualport type='openvswitch'><parameters interfaceid='{port_id}'/></virtualport>
        </interface></devices></domain>"""
        expansions = []
        for index in (1, 2):
            identifier = f"00000000-0000-4000-8000-00000000000{index}"
            expansions.extend(
                [
                    {
                        "name": "dominfo",
                        "identifier": identifier,
                        "exit_code": 0,
                        "parsed": f"Name: vm-{index}\nState: running\n",
                    },
                    {
                        "name": "domain_xml",
                        "identifier": identifier,
                        "exit_code": 0,
                        "parsed": xml.format(name=f"vm-{index}", uuid=identifier, mac=f"fa:16:3e:00:00:0{index}", target=f"tap-{index}", port_id=f"port-{index}"),
                    },
                ]
            )
        results = [
            {
                "site": "SITE-A",
                "host": "compute-01.example.invalid",
                "commands": [{"name": "libvirt_vm_ids", "expanded": expansions}],
                "entities": [
                    {
                        "entity": "ovs_interfaces",
                        "items": {
                            "headings": ["name", "external_ids"],
                            "data": [
                                ["tap-1", ["map", [["iface-id", "port-1"]]]],
                                ["tap-2", ["map", [["iface-id", "port-2"]]]],
                            ],
                        },
                    },
                    {
                        "entity": "ovs_ports",
                        "items": {
                            "headings": ["name", "tag"],
                            "data": [["tap-1", ["set", [42]]], ["tap-2", ["set", [42]]]],
                        },
                    },
                ],
            }
        ]
        topology = vm_topology.build_vm_topology(results, "2026-08-11T00:00:00+03:00")
        self.assertEqual(len(topology["virtual_machines"]), 2)
        self.assertEqual(topology["shared_segments"][0]["vm_count"], 2)
        self.assertEqual(topology["shared_segments"][0]["confidence"], "inferred")
        self.assertEqual(topology["shared_segments"][0]["kind"], "ovs_local_vlan")
        drawing = vm_topology.render_drawio(topology)
        self.assertIn("vm-1", drawing)
        self.assertIn("Пунктир", drawing)
        self.assertIn('name="Обзор"', drawing)

    def test_neutron_port_is_resolved_from_linux_bridge_prefix(self) -> None:
        port_id = "a0782347-84aa-4a00-8000-000000000001"
        resolved = vm_topology._resolve_port_id(
            {"source": "qbra0782347-84", "target": "tapa0782347-84", "port_id": ""},
            {port_id: {"id": port_id}},
        )
        self.assertEqual(resolved, port_id)


if __name__ == "__main__":
    unittest.main()
