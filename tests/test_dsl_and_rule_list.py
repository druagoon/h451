from __future__ import annotations

import pytest

from h451.ir import (
    DomainRule,
    DomainType,
)
from h451.manifest import RuleListFormat
from h451.sources import ParsedDSL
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
    assert isinstance(parsed, ParsedDSL)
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


def test_parse_surge_list_comments_options_and_skips() -> None:
    surge_text = """
    // surge comment
    # hash comment
    ; semicolon comment
    DOMAIN,api.example.com // inline slash comment
    DOMAIN-SUFFIX,example.org,Proxy # inline hash comment
    DOMAIN-KEYWORD,broker,extended-matching
    DOMAIN-WILDCARD,futu?.com,no-resolve
    IP-CIDR,10.0.0.0/8,no-resolve
    PROCESS-NAME,Surge
    URL-REGEX,^https://example\\.com/api
    AND,((DOMAIN,a.com),(PROTOCOL,TCP))
    RULE-SET,https://example.invalid/sub.list
    """
    parsed = parse_rule_list(surge_text, RuleListFormat.SURGE_LIST)
    assert parsed.rules == (
        DomainRule(DomainType.FULL, "api.example.com"),
        DomainRule(DomainType.SUFFIX, "example.org"),
        DomainRule(DomainType.KEYWORD, "broker"),
        DomainRule(DomainType.WILDCARD, "futu?.com"),
    )
    assert parsed.skipped_by_type == {
        "IP-CIDR": 1,
        "PROCESS-NAME": 1,
        "URL-REGEX": 1,
        "AND": 1,
        "RULE-SET": 1,
    }


def test_parse_surge_domainset_full_and_suffix_semantics() -> None:
    domainset_text = """
    # full-line hash comment
    ; full-line semicolon comment
    // full-line slash comment
    exact.example.com // inline slash comment
    .suffix.example.com # inline hash comment
    .another.org ; inline semicolon comment
    """
    parsed = parse_rule_list(domainset_text, RuleListFormat.SURGE_DOMAINSET)
    assert parsed.rules == (
        DomainRule(DomainType.FULL, "exact.example.com"),
        DomainRule(DomainType.SUFFIX, "suffix.example.com"),
        DomainRule(DomainType.SUFFIX, "another.org"),
    )
    assert parsed.skipped_by_type == {}


def test_parse_domain_regex_preserves_commas() -> None:
    surge_text = r"""
    DOMAIN-REGEX,^cdn[0-9]{1,3}\.example\.com$
    DOMAIN-REGEX,^edge[a-z]{2,}\.example\.org$,extended-matching
    DOMAIN-REGEX,^host[a,b]+\.net$,Proxy
    DOMAIN-REGEX,^escaped\,comma\.io$,no-resolve
    """
    parsed_surge = parse_rule_list(surge_text, RuleListFormat.SURGE_LIST)
    assert parsed_surge.rules == (
        DomainRule(DomainType.REGEX, r"^cdn[0-9]{1,3}\.example\.com$"),
        DomainRule(DomainType.REGEX, r"^edge[a-z]{2,}\.example\.org$"),
        DomainRule(DomainType.REGEX, r"^host[a,b]+\.net$"),
        DomainRule(DomainType.REGEX, r"^escaped\,comma\.io$"),
    )

    clash_yaml = """
    payload:
      - 'DOMAIN-REGEX,^node[0-9]{1,4}\\.example\\.com$'
      - 'DOMAIN-REGEX,^shard[x,y]{1,2}\\.example\\.com$,Proxy'
    """
    parsed_clash = parse_rule_list(clash_yaml, RuleListFormat.CLASH_YAML)
    assert parsed_clash.rules == (
        DomainRule(DomainType.REGEX, r"^node[0-9]{1,4}\.example\.com$"),
        DomainRule(DomainType.REGEX, r"^shard[x,y]{1,2}\.example\.com$"),
    )
