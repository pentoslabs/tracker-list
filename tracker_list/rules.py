"""The rules this project works with: a parsed network filter, and the WebKit content rule it becomes."""

from dataclasses import dataclass
from re import escape
from typing import Literal, TypedDict

# Every url-filter starts this way: the host itself or any of its subdomains, over http or https.
HOST_PREFIX = r"^https?://([^/]+\.)?"

Trigger = dict[str, str | bool | list[str]]
ActionType = Literal["block", "block-cookies", "ignore-previous-rules"]


class Action(TypedDict):
    type: ActionType


class ContentRule(TypedDict):
    trigger: Trigger
    action: Action


@dataclass(frozen=True)
class NetworkRule:
    """A domain-anchored network filter (`||host[/path]`, maybe with options), or its `@@` exception."""

    host: str
    path: str | None = None  # a WebKit regex fragment after the host, already escaped
    is_exception: bool = False
    third_party: bool | None = None
    resource_types: tuple[str, ...] = ()
    if_domains: tuple[str, ...] = ()
    unless_domains: tuple[str, ...] = ()
    case_sensitive: bool = False

    @property
    def is_bare_host(self) -> bool:
        """A plain `||host^`: blocks the host and its subdomains on every page, whatever is loaded."""
        return not (self.is_exception or self.path or self.resource_types or self.if_domains or self.unless_domains)

    def trigger(self) -> Trigger:
        trigger: Trigger = {"url-filter": HOST_PREFIX + escape(self.host).replace(r"\-", "-") + (self.path or "")}
        if self.case_sensitive:
            trigger["url-filter-is-case-sensitive"] = True
        if self.third_party is not None:
            trigger["load-type"] = ["third-party" if self.third_party else "first-party"]
        if self.resource_types:
            trigger["resource-type"] = sorted(self.resource_types)
        if self.if_domains:
            trigger["if-domain"] = [f"*{domain}" for domain in sorted(self.if_domains)]
        if self.unless_domains:
            trigger["unless-domain"] = [f"*{domain}" for domain in sorted(self.unless_domains)]
        return trigger
