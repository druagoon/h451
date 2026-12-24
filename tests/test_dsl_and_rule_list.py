from __future__ import annotations

import pytest

from h451.ir import (
    DomainRule,
    DomainType,
    IPRule,
    IPType,
)
from h451.manifest import RuleListFormat
from h451.sources import ParsedDSL
from h451.sources.dsl import (
    parse_dsl,
    parse_ip_spec,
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
    ip-cidr:192.168.0.0/16 # private v4
    ip-cidr:fc00::/7
    ip-asn:62041
    clash:PROCESS-NAME,CurseForge.exe
    clash:AND,((DOMAIN-WILDCARD,cdn.*),(NOT,((GEOSITE,cn))))
    !ads.example.com
    !full:blocked.example.com
    !ip-cidr:10.0.0.0/8
    !ip-asn:12345
    """
    parsed = parse_dsl(content)
    assert isinstance(parsed, ParsedDSL)
    assert parsed.domains == (
        DomainRule(DomainType.SUFFIX, "example.com"),
        DomainRule(DomainType.FULL, "dl.google.com"),
        DomainRule(DomainType.KEYWORD, "amazon"),
        DomainRule(DomainType.WILDCARD, "laohu?.com"),
        DomainRule(DomainType.REGEX, r"^cdn[0-9]+\.example\.com$"),
        DomainRule(DomainType.SUFFIX, "itunes.apple.com", frozenset({"cn", "media"})),
    )
    assert parsed.domain_excludes == (
        DomainRule(DomainType.SUFFIX, "ads.example.com"),
        DomainRule(DomainType.FULL, "blocked.example.com"),
    )
    assert parsed.ips == (
        IPRule(IPType.CIDR4, "192.168.0.0/16"),
        IPRule(IPType.CIDR6, "fc00::/7"),
        IPRule(IPType.ASN, "62041"),
    )
    assert parsed.ip_excludes == (
        IPRule(IPType.CIDR4, "10.0.0.0/8"),
        IPRule(IPType.ASN, "12345"),
    )
    assert parsed.clash_extras == (
        "PROCESS-NAME,CurseForge.exe",
        "AND,((DOMAIN-WILDCARD,cdn.*),(NOT,((GEOSITE,cn))))",
    )


def test_domain_exclusions_reject_attributes_but_preserve_regex() -> None:
    with pytest.raises(ValueError, match=r"rules\.txt:2: Domain exclusions do not support attributes"):
        parse_dsl("example.com @cn\n!example.com @cn", source_name="rules.txt")

    parsed = parse_dsl("!example.com\n!full: api.example.org\n!regexp:^foo @cn$")
    assert parsed.domain_excludes == (
        DomainRule(DomainType.SUFFIX, "example.com"),
        DomainRule(DomainType.FULL, "api.example.org"),
        DomainRule(DomainType.REGEX, "^foo @cn$"),
    )


def test_parse_rule_spec_and_clash_extra_errors() -> None:
    with pytest.raises(ValueError, match="Unsupported rule prefix"):
        parse_rule_spec("unknown:example.com")
    with pytest.raises(ValueError, match="RE2 does not support"):
        parse_rule_spec("regexp:^(?!foo).*\\.com$")
    with pytest.raises(ValueError, match="Unsupported IP rule spec"):
        parse_ip_spec("192.168.0.0/16")
    with pytest.raises(ValueError, match="expected 'RULE-TYPE,VALUE'"):
        parse_dsl("clash:PROCESS-NAME")
    with pytest.raises(ValueError, match="must not include a trailing policy"):
        parse_dsl("clash:PROCESS-NAME,CurseForge.exe,Game")
    with pytest.raises(ValueError, match="not supported for 'clash:'"):
        parse_dsl("!clash:PROCESS-NAME,CurseForge.exe")


def test_parse_clash_yaml_extracts_domains_and_ips() -> None:
    yaml_text = """
    payload:
      - DOMAIN-SUFFIX,ibkr.com,Broker
      - DOMAIN,login.broker.com
      - DOMAIN-KEYWORD,broker
      - DOMAIN-WILDCARD,futu?.com
      - IP-CIDR,1.2.3.0/24,no-resolve
      - IP-CIDR6,2001:db8::/32,Broker,no-resolve
      - IP-ASN,62041,no-resolve
      - PROCESS-NAME,CurseForge.exe
    """
    parsed = parse_rule_list(yaml_text, RuleListFormat.CLASH_YAML)
    assert parsed.domains == (
        DomainRule(DomainType.SUFFIX, "ibkr.com"),
        DomainRule(DomainType.FULL, "login.broker.com"),
        DomainRule(DomainType.KEYWORD, "broker"),
        DomainRule(DomainType.WILDCARD, "futu?.com"),
    )
    assert parsed.ips == (
        IPRule(IPType.CIDR4, "1.2.3.0/24"),
        IPRule(IPType.CIDR6, "2001:db8::/32"),
        IPRule(IPType.ASN, "62041"),
    )
    assert parsed.skipped_by_type == {"PROCESS-NAME": 1}


def test_parse_qx_list_extracts_ip6_and_skips_geoip() -> None:
    qx_text = """
    ; comment
    HOST-SUFFIX,wise.com,Bank
    HOST,api.wise.com,Bank
    HOST-WILDCARD,*.s3.*.amazonaws.com,Download
    IP6-CIDR,2001:db8::/32,Bank
    GEOIP,CN,China
    """
    parsed = parse_rule_list(qx_text, RuleListFormat.QX_LIST)
    assert len(parsed.domains) == 3
    assert parsed.ips == (IPRule(IPType.CIDR6, "2001:db8::/32"),)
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
    assert parsed.domains == (
        DomainRule(DomainType.FULL, "api.example.com"),
        DomainRule(DomainType.SUFFIX, "example.org"),
        DomainRule(DomainType.KEYWORD, "broker"),
        DomainRule(DomainType.WILDCARD, "futu?.com"),
    )
    assert parsed.ips == (IPRule(IPType.CIDR4, "10.0.0.0/8"),)
    assert parsed.skipped_by_type == {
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
    assert parsed.domains == (
        DomainRule(DomainType.FULL, "exact.example.com"),
        DomainRule(DomainType.SUFFIX, "suffix.example.com"),
        DomainRule(DomainType.SUFFIX, "another.org"),
    )
    assert parsed.ips == ()
    assert parsed.skipped_by_type == {}


def test_parse_ip_text() -> None:
    text = """
    # comment
    192.168.0.0/16
    ip-cidr:2001:db8::/32
    ip-asn:62041
    """
    parsed = parse_rule_list(text, RuleListFormat.IP_TEXT)
    assert parsed.domains == ()
    assert parsed.ips == (
        IPRule(IPType.CIDR4, "192.168.0.0/16"),
        IPRule(IPType.CIDR6, "2001:db8::/32"),
        IPRule(IPType.ASN, "62041"),
    )


def test_parse_domain_regex_preserves_commas() -> None:
    surge_text = r"""
    DOMAIN-REGEX,^cdn[0-9]{1,3}\.example\.com$
    DOMAIN-REGEX,^edge[a-z]{2,}\.example\.org$,extended-matching
    DOMAIN-REGEX,^host[a,b]+\.net$,Proxy
    DOMAIN-REGEX,^escaped\,comma\.io$,no-resolve
    """
    parsed_surge = parse_rule_list(surge_text, RuleListFormat.SURGE_LIST)
    assert parsed_surge.domains == (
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
    assert parsed_clash.domains == (
        DomainRule(DomainType.REGEX, r"^node[0-9]{1,4}\.example\.com$"),
        DomainRule(DomainType.REGEX, r"^shard[x,y]{1,2}\.example\.com$"),
    )
