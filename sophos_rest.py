from __future__ import annotations

import os
from collections.abc import Iterator
from urllib.parse import urlsplit
from uuid import UUID

import requests
import urllib3
from urllib3.exceptions import InsecureRequestWarning

from sophos_api import (
    RuleAmbiguousError,
    RuleNotFoundError,
    RuleStatus,
    SophosAPIError,
    SophosFirewallClient,
    VALID_STATUSES,
)


class SophosRESTClient:
    backend = "rest"

    def __init__(self, host: str, port: str, api_key: str, verify_tls: bool, timeout: int) -> None:
        self.base_url = f"https://{host}:{port}/api/firewall-config/v1"
        self.api_key = api_key
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.session = requests.Session()
        if not verify_tls:
            urllib3.disable_warnings(InsecureRequestWarning)

    def supports_rest(self) -> bool:
        # A collection read avoids mistaking a missing rule for a missing API.
        response = self._request("GET", "/firewall/rules/ipv4", params={"pageSize": 1})
        if response.status_code == 404:
            return False
        if response.is_redirect:
            location = urlsplit(response.headers["Location"])
            same_host = location.netloc in {"", urlsplit(self.base_url).netloc}
            if same_host and location.path.startswith("/webconsole/"):
                return False
        data = self._response_object(response)
        if not isinstance(data.get("items"), list):
            raise SophosAPIError("Unexpected response from the Sophos REST rules endpoint.")
        return True

    def get_rule_status(self, name: str) -> RuleStatus:
        family, rule = self._find_rule(name)
        return self._rule_status(rule, family)

    def get_rule_group_memberships(self, rule_names: list[str]) -> dict[str, str]:
        # SFOS 23 REST does not expose firewall rule groups.
        return {}

    def set_rule_status(self, name: str, status: str | None) -> RuleStatus:
        if status is not None and status not in VALID_STATUSES:
            raise ValueError(f"Invalid firewall rule status: {status!r}")

        family, rule = self._find_rule(name)
        current = self._rule_status(rule, family)
        if status is None:
            status = "Disable" if current.enabled else "Enable"
        if current.status == status:
            return current

        try:
            rule_id = UUID(rule["id"])
        except (KeyError, ValueError, AttributeError, TypeError) as exc:
            raise SophosAPIError(f"Firewall rule {name!r} has no valid REST ID.") from exc
        path = f"/firewall/rules/{family.lower()}/{rule_id}"
        self._response_object(self._request("PATCH", path, json={"enabled": status == "Enable"}))
        updated = self._rule_status(self._response_object(self._request("GET", path)), family)
        if updated.name != name or updated.status != status:
            raise SophosAPIError(f"Could not verify the new status of firewall rule {name!r}.")
        return updated

    def _find_rule(self, name: str) -> tuple[str, dict]:
        matches = [
            (family, rule)
            for family in ("IPv4", "IPv6")
            for rule in self._matching_rules(family, name)
        ]
        if not matches:
            raise RuleNotFoundError(f"Firewall rule {name!r} was not found")
        if len(matches) > 1:
            raise RuleAmbiguousError(f"More than one firewall rule matched {name!r}")
        return matches[0]

    def _matching_rules(self, family: str, name: str) -> Iterator[dict]:
        page = 1
        while True:
            response = self._request(
                "GET", f"/firewall/rules/{family.lower()}",
                params={"nameContains": name, "page": page, "pageTotal": "true"},
            )
            data = self._response_object(response)
            items = data.get("items")
            pages = data.get("pages")
            if not isinstance(items, list) or not isinstance(pages, dict):
                raise SophosAPIError("Unexpected pagination from the Sophos REST rules endpoint.")
            total = pages.get("total")
            if type(total) is not int or pages.get("current") != page:
                raise SophosAPIError("Unexpected page number from the Sophos REST rules endpoint.")
            yield from (rule for rule in items if isinstance(rule, dict) and rule.get("name") == name)
            if page >= total:
                return
            page += 1

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            return self.session.request(
                method, f"{self.base_url}{path}", headers=headers, allow_redirects=False,
                verify=self.verify_tls, timeout=self.timeout, **kwargs,
            )
        except requests.RequestException as exc:
            raise SophosAPIError(f"Could not reach the Sophos REST API ({type(exc).__name__}).") from exc

    def _response_object(self, response: requests.Response) -> dict:
        if response.status_code in {401, 403}:
            if not self.api_key:
                raise SophosAPIError("The Sophos REST API requires SFOS_API_KEY.")
            raise SophosAPIError(
                f"Sophos REST API access denied (HTTP {response.status_code}). "
                "Check the API key, its permissions and allowed IP hosts."
            )
        if response.status_code != 200:
            raise SophosAPIError(f"Sophos REST API returned HTTP {response.status_code}.")
        try:
            data = response.json()
        except ValueError as exc:
            raise SophosAPIError("The Sophos REST API returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise SophosAPIError("The Sophos REST API returned an unexpected JSON response.")
        return data

    @staticmethod
    def _rule_status(rule: dict, family: str) -> RuleStatus:
        name, enabled = rule.get("name"), rule.get("enabled")
        if not isinstance(name, str) or not isinstance(enabled, bool):
            raise SophosAPIError("The Sophos REST API returned a rule without a valid name or enabled state.")
        policy_type = "HTTPBased" if rule.get("ruleType") == "waf" else "Network"
        if rule.get("userAuthentication") is not None:
            policy_type = "User"
        return RuleStatus(
            name=name,
            status="Enable" if enabled else "Disable",
            policy_type=policy_type,
            ip_family=family,
            source_zones=SophosRESTClient._selector_names(rule.get("sourceZones")),
            source_networks=SophosRESTClient._selector_names(rule.get("sourceNetworks")),
        )

    @staticmethod
    def _selector_names(selector: object) -> tuple[str, ...]:
        if not isinstance(selector, dict):
            return ()
        if selector.get("any") is True:
            return ("Any",)
        return tuple(
            ref["name"]
            for entries in selector.values() if isinstance(entries, list)
            for ref in entries if isinstance(ref, dict) and isinstance(ref.get("name"), str)
        )


def make_client() -> SophosFirewallClient | SophosRESTClient:
    mode = os.environ.get("SFOS_API_MODE", "").strip().lower() or "auto"
    if mode not in {"auto", "legacy", "rest"}:
        raise SophosAPIError("SFOS_API_MODE must be auto, legacy or rest.")
    host = os.environ.get("SFOS_HOST", "").strip()
    if not host:
        raise SophosAPIError("SFOS_HOST is required.")
    port = os.environ.get("SFOS_PORT", "4444")
    tls_setting = os.environ.get("SFOS_VERIFY_TLS", "")
    verify_tls = not tls_setting or tls_setting.strip().lower() in {"1", "true", "yes", "on"}
    try:
        timeout = int(os.environ.get("SFOS_TIMEOUT", "30"))
    except ValueError as exc:
        raise SophosAPIError("SFOS_TIMEOUT must be an integer.") from exc
    if timeout <= 0:
        raise SophosAPIError("SFOS_TIMEOUT must be positive.")

    if mode != "legacy":
        api_key = os.environ.get("SFOS_API_KEY", "").strip()
        rest = SophosRESTClient(host, port, api_key, verify_tls, timeout)
        if mode == "rest" or rest.supports_rest():
            if not api_key:
                raise SophosAPIError("The Sophos REST API requires SFOS_API_KEY.")
            return rest

    username = os.environ.get("SFOS_USERNAME", "")
    password = os.environ.get("SFOS_PASSWORD", "")
    if not username or not password:
        raise SophosAPIError("Legacy SFOS access requires SFOS_USERNAME and SFOS_PASSWORD.")
    return SophosFirewallClient(host, port, username, password, verify_tls, timeout)
