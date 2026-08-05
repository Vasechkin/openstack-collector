from __future__ import annotations

import unittest

import openstack_collector as collector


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


if __name__ == "__main__":
    unittest.main()
