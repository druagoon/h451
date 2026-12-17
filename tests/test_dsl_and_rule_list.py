from __future__ import annotations

import pytest

from h451.ir import (
    DomainRule,
    DomainType,
)
from h451.manifest import RuleListFormat
from h451.sources.dsl import (
    parse_dsl,
    parse_rule_spec,
)
from h451.sources.rule_list import parse_rule_list


def test_parse_dsl_all_constructs() -> None:
    content = """
    # header comment
    example.com # inline comment
    full:dl.google.com
    keyword:amazon
    wildcard:laohu?.com
    regexp:^cdn[0-9]+\\.example\\.com$
    itunes.apple.com @cn @media
    !ads.example.com
    !full:blocked.example.com
    """
    parsed = parse_dsl(content)
    assert parsed.rules == (
        DomainRule(DomainType.SUFFIX, "example.com"),
        DomainRule(DomainType.FULL, "dl.google.com"),
        DomainRule(DomainType.KEYWORD, "amazon"),
        DomainRule(DomainType.WILDCARD, "laohu?.com"),
        DomainRule(DomainType.REGEX, r"^cdn[0-9]+\.example\.com$"),
        DomainRule(DomainType.SUFFIX, "itunes.apple.com", frozenset({"cn", "media"})),
    )
    assert parsed.excludes == (
        DomainRule(DomainType.SUFFIX, "ads.example.com"),
        DomainRule(DomainType.FULL, "blocked.example.com"),
    )


def test_parse_rule_spec_errors() -> None:
    with pytest.raises(ValueError, match="Unsupported rule prefix"):
        parse_rule_spec("unknown:example.com")
    with pytest.raises(ValueError, match="RE2 does not support"):
        parse_rule_spec("regexp:^(?!foo).*\\.com$")


def test_parse_clash_yaml_skips_non_domain_rules() -> None:
    yaml_text = """
    payload:
      - DOMAIN-SUFFIX,ibkr.com,Broker
      - DOMAIN,login.broker.com
      - DOMAIN-KEYWORD,broker
      - DOMAIN-WILDCARD,futu?.com
      - IP-CIDR,1.2.3.0/24,no-resolve
      - PROCESS-NAME,CurseForge.exe
    """
    parsed = parse_rule_list(yaml_text, RuleListFormat.CLASH_YAML)
    assert parsed.rules == (
        DomainRule(DomainType.SUFFIX, "ibkr.com"),
        DomainRule(DomainType.FULL, "login.broker.com"),
        DomainRule(DomainType.KEYWORD, "broker"),
        DomainRule(DomainType.WILDCARD, "futu?.com"),
    )
    assert parsed.skipped_by_type == {"IP-CIDR": 1, "PROCESS-NAME": 1}


def test_parse_qx_list_skips_non_domain() -> None:
    qx_text = """
    ; comment
    HOST-SUFFIX,wise.com,Bank
    HOST,api.wise.com,Bank
    HOST-WILDCARD,*.s3.*.amazonaws.com,Download
    GEOIP,CN,China
    """
    parsed = parse_rule_list(qx_text, RuleListFormat.QX_LIST)
    assert len(parsed.rules) == 3
    assert parsed.skipped_by_type == {"GEOIP": 1}
