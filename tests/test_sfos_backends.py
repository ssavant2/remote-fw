import json
import os
import unittest
from unittest.mock import patch

import requests

from app import app
from sophos_api import DeferredRuleUpdate, RuleStatus, SophosFirewallClient
from sophos_rest import SophosRESTClient, make_client


RULE_NAME = "Lab / IPv6 å"
RULE_ID = "d725aa47-ae76-458a-9b2b-e1d0ddc79fe2"


def response(status=200, data=None, location=None):
    result = requests.Response()
    result.status_code = status
    result._content = json.dumps(data).encode()
    if location:
        result.headers["Location"] = location
    return result


def rule_page(*items, current=1, total=1):
    return response(data={"items": list(items), "pages": {"current": current, "total": total}})


class FirewallBackendTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "SFOS_HOST": "firewall.example.test",
            "SFOS_PORT": "4444",
            "SFOS_API_MODE": "auto",
            "SFOS_API_KEY": "test-key",
            "SFOS_TOGGLE_METHOD": "gui",
            "SFOS_USERNAME": "legacy-user",
            "SFOS_PASSWORD": "legacy-password",
            "RULE_NAMES": RULE_NAME,
            "RULE_GROUPS": f"{RULE_NAME}=Lab group",
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        http = patch.object(requests.Session, "request")
        self.http = http.start()
        self.addCleanup(http.stop)
        self.web = app.test_client()
        self.rule = {
            "id": RULE_ID,
            "name": RULE_NAME,
            "enabled": False,
            "ruleType": "firewall",
            "sourceZones": {"zones": [{"name": "lan"}]},
            "sourceNetworks": {"ipv6Groups": [{"name": "Hosts"}], "macAddresses": [{"name": "Device"}]},
        }

    def toggle(self):
        return self.web.post("/toggle", json={"name": RULE_NAME, "target_status": "Enable"})

    def test_rest_status_reads_paginated_rules_and_displays_configured_group(self):
        similar = dict(self.rule, name=f"{RULE_NAME} copy")
        self.http.side_effect = [rule_page(), rule_page(), rule_page(similar, total=2), rule_page(self.rule, current=2, total=2)]

        result = self.web.get("/status")

        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["backend"], "rest")
        rule = result.json["rules"][0]
        self.assertEqual(rule["status"], "Disable")
        self.assertEqual(rule["ip_family"], "IPv6")
        self.assertEqual(rule["source_zones"], ["lan"])
        self.assertEqual(rule["source_networks"], ["Hosts", "Device"])
        self.assertEqual(rule["group_name"], "Lab group")
        self.assertEqual(self.http.call_args.kwargs["params"]["nameContains"], RULE_NAME)

    def test_rest_toggle_patches_only_enabled_by_id_and_reads_back(self):
        os.environ["SFOS_TOGGLE_METHOD"] = "xml"
        del os.environ["SFOS_USERNAME"], os.environ["SFOS_PASSWORD"]
        updated = dict(self.rule, enabled=True)
        self.http.side_effect = [rule_page(), rule_page(), rule_page(self.rule), response(data=updated), response(data=updated)]

        result = self.toggle()

        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["rule"]["status"], "Enable")
        self.assertEqual(result.json["group_restore"], {"status": "none"})
        patch_call, read_call = self.http.call_args_list[-2:]
        url = f"https://firewall.example.test:4444/api/firewall-config/v1/firewall/rules/ipv6/{RULE_ID}"
        self.assertEqual(patch_call.args, ("PATCH", url))
        self.assertEqual(patch_call.kwargs["json"], {"enabled": True})
        self.assertEqual(patch_call.kwargs["headers"]["Authorization"], "Bearer test-key")
        self.assertFalse(patch_call.kwargs["allow_redirects"])
        self.assertEqual(read_call.args, ("GET", url))

    def test_rest_disables_ipv4_and_skips_an_already_disabled_rule(self):
        enabled = dict(self.rule, enabled=True, sourceNetworks={"any": True})
        disabled = dict(enabled, enabled=False)
        self.http.side_effect = [
            rule_page(), rule_page(enabled), rule_page(), response(data=disabled), response(data=disabled),
            rule_page(), rule_page(disabled), rule_page(),
        ]

        payload = {"name": RULE_NAME, "target_status": "Disable"}
        for _ in range(2):
            result = self.web.post("/toggle", json=payload)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json["rule"]["source_networks"], ["Any"])
            self.assertFalse(result.json["rule"]["enabled"])

        writes = [call for call in self.http.call_args_list if call.args[0] == "PATCH"]
        self.assertEqual(len(writes), 1)
        self.assertTrue(writes[0].args[1].endswith(f"/firewall/rules/ipv4/{RULE_ID}"))
        self.assertEqual(writes[0].kwargs["json"], {"enabled": False})

    def test_rest_rejects_ambiguous_names_across_ip_families(self):
        self.http.side_effect = [rule_page(), rule_page(self.rule), rule_page(self.rule)]

        self.assertEqual(self.toggle().status_code, 502)
        self.assertTrue(all(call.args[0] == "GET" for call in self.http.call_args_list))

    def test_rest_failed_verification_never_retries_or_switches_backend(self):
        self.http.side_effect = [rule_page(), rule_page(), rule_page(self.rule), response(data=self.rule), response(data=self.rule)]

        result = self.web.post("/toggle", json={"name": RULE_NAME})

        self.assertEqual(result.status_code, 502)
        self.assertEqual([call.args[0] for call in self.http.call_args_list], ["GET", "GET", "GET", "PATCH", "GET"])
        self.assertEqual(self.http.call_args_list[-2].kwargs["json"], {"enabled": True})

    def test_legacy_gui_and_xml_are_still_selected(self):
        del os.environ["SFOS_API_KEY"]
        self.http.return_value = response(404)
        enabled = RuleStatus(RULE_NAME, "Enable")
        with patch.object(SophosFirewallClient, "set_rule_status_via_gui", return_value=enabled) as gui:
            self.assertEqual(self.toggle().status_code, 200)
            gui.assert_called_once_with(RULE_NAME, "Enable")
        self.assertNotIn("Authorization", self.http.call_args.kwargs["headers"])
        os.environ["SFOS_TOGGLE_METHOD"] = "xml"
        with patch.object(SophosFirewallClient, "set_rule_status_deferred_group_restore", return_value=DeferredRuleUpdate(enabled)) as xml:
            self.assertEqual(self.toggle().status_code, 200)
            xml.assert_called_once_with(RULE_NAME, "Enable", group_name="Lab group")

    def test_legacy_webconsole_redirect_and_explicit_modes(self):
        self.http.return_value = response(302, location="/webconsole/webpages/index.jsp")
        self.assertIsInstance(make_client(), SophosFirewallClient)
        for mode, cls in [("legacy", SophosFirewallClient), ("rest", SophosRESTClient)]:
            with self.subTest(mode=mode):
                os.environ["SFOS_API_MODE"] = mode
                self.http.reset_mock()
                self.assertIsInstance(make_client(), cls)
                self.http.assert_not_called()

    def test_probe_errors_do_not_downgrade_and_release_mutation_lock(self):
        for status in (401, 403, 500):
            with self.subTest(status=status):
                self.http.reset_mock()
                self.http.return_value = response(status)
                self.assertEqual(self.toggle().status_code, 502)
                self.http.assert_called_once()
        self.http.side_effect = requests.exceptions.SSLError()
        self.assertEqual(self.toggle().status_code, 502)
        self.http.side_effect = None
        self.http.return_value = response(401)
        del os.environ["SFOS_API_KEY"]
        self.assertIn("SFOS_API_KEY", self.web.get("/status").json["error"])


if __name__ == "__main__":
    unittest.main()
