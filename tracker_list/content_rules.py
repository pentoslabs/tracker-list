"""NetworkRules → a WebKit content rule list: blocks first, exceptions last, redundancies dropped."""

from json import dumps

from tracker_list.rules import ActionType, ContentRule, NetworkRule


def parent_domains(host: str) -> list[str]:
    """`a.b.example.com` → `b.example.com`, `example.com` (never the top-level domain)."""
    labels = host.split(".")
    return [".".join(labels[index:]) for index in range(1, len(labels) - 1)]


def whole_host_blocks(rules: list[NetworkRule]) -> set[str]:
    """Hosts blocked whole by a bare rule, leaving out those a parent host's bare rule already covers."""
    bare = {rule.host for rule in rules if rule.is_bare_host and rule.third_party is not False}
    return {host for host in bare if not any(parent in bare for parent in parent_domains(host))}


def build_content_rules(
    rules: list[NetworkRule], action: ActionType, allowed_hosts: list[str], third_party_only: bool = False
) -> list[ContentRule]:
    """WebKit rules for `rules` with `action`, then their exceptions and `allowed_hosts` (WebKit's
    `ignore-previous-rules` only undoes the rules before it). Duplicates, and blocks inside a host
    that's blocked whole, are dropped."""
    whole_hosts = whole_host_blocks(rules)
    blocks: list[ContentRule] = []
    exceptions: list[ContentRule] = []
    seen: set[tuple[bool, str]] = set()
    for rule in rules:
        if not rule.is_exception and _is_redundant(rule, whole_hosts):
            continue
        trigger = rule.trigger()
        if third_party_only and not rule.is_exception:
            trigger["load-type"] = ["third-party"]
        key = (rule.is_exception, dumps(trigger, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        if rule.is_exception:
            exceptions.append({"trigger": trigger, "action": {"type": "ignore-previous-rules"}})
        else:
            blocks.append({"trigger": trigger, "action": {"type": action}})
    exceptions += [
        {"trigger": NetworkRule(host=host).trigger(), "action": {"type": "ignore-previous-rules"}}
        for host in allowed_hosts
    ]
    return blocks + exceptions


def _is_redundant(rule: NetworkRule, whole_hosts: set[str]) -> bool:
    if rule.is_bare_host:
        # A bare host that a parent host's bare rule (or an identical one) already covers.
        return rule.host not in whole_hosts
    return rule.host in whole_hosts or any(parent in whole_hosts for parent in parent_domains(rule.host))
