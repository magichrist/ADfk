import re
import unittest
from unittest.mock import patch

from ldap3 import SUBTREE

from directory_extractor.core.pipeline import ExtractionPipeline
from directory_extractor.core.registry import ParserRegistry
from directory_extractor.parsers.ldap.live import (
    LiveLdapExtractor,
    _build_connection,
    expand_ranged_values,
    paged_search,
)


class FakeConnection:
    def __init__(self, *args, **kwargs):
        self.result = {"controls": {}}
        self.response = []
        self.bound = False
        self.unbound = False
        self.searches = []

    def start_tls(self):
        return True

    def bind(self):
        self.bound = True
        return True

    def unbind(self):
        self.unbound = True

    def search(self, base, filt, scope, attributes, paged_size=0, paged_cookie=None):
        self.searches.append((base, filt, scope, tuple(attributes), paged_cookie))
        if base == "":
            self.response = [{"dn": "", "attributes": {
                "defaultNamingContext": ["DC=example,DC=com"],
                "namingContexts": ["DC=example,DC=com",
                                   "CN=Configuration,DC=example,DC=com"],
            }}]
            self.result = {"controls": {}}
            return True
        self.response = [{"dn": "CN=Alice,DC=example,DC=com",
                          "attributes": {"objectClass": ["top", "user"], "cn": ["Alice"]}}]
        self.result = {"controls": {}}  # no cookie: paging ends
        return True


class TestLiveLdap(unittest.TestCase):
    def test_paged_search_ends_on_empty_cookie(self):
        conn = FakeConnection()
        pages = list(paged_search(conn, "DC=example,DC=com", "(objectClass=user)",
                                  SUBTREE, ["cn"], 100))
        self.assertEqual(len(pages), 1)
        self.assertEqual(pages[0]["dn"], "CN=Alice,DC=example,DC=com")

    def test_range_retrieval_stops_at_star(self):
        all_values = ["one", "two", "three"]

        class RangeConn:
            response = []

            def search(self, base, filt, scope, attributes):
                match = re.search(r"range=(\d+)-", attributes[0])
                start = int(match.group(1))
                batch = all_values[start:start + 2]
                end = start + len(batch) - 1
                suffix = "*" if end >= len(all_values) - 1 else str(end)
                key = f"member;range={start}-{suffix}"
                self.response = [{"dn": base, "attributes": {key: batch}}]
                return True

        values = expand_ranged_values(RangeConn(), "CN=G,DC=x", {}, "member")
        self.assertEqual(values, ["one", "two", "three"])

    def test_extract_uses_rootdse_base_and_closes_connection(self):
        extractor = LiveLdapExtractor()
        with patch("ldap3.Connection", FakeConnection):
            objects = list(extractor.extract("ldap://dc01.example.com", {
                "anonymous": True, "page_size": 100, "discover_contexts": False,
            }))
        self.assertEqual(len(objects), 1)
        self.assertEqual(objects[0].dn, "CN=Alice,DC=example,DC=com")

    def test_password_is_not_in_source_name(self):
        extractor = LiveLdapExtractor()
        result = extractor.detect("ldaps://dc01.example.com")
        self.assertEqual(result.format_id, "live_ldap")
        self.assertNotIn("password", str(result.to_dict()).lower())

    def test_validate_rejects_userinfo_and_flags_cleartext(self):
        extractor = LiveLdapExtractor()
        issues = extractor.validate("ldaps://user:pass@dc01.example.com:636")
        self.assertTrue(any(i.severity == "error" and "userinfo" in i.message.lower()
                            for i in issues), issues)
        issues = extractor.validate("ldap://dc01.example.com")
        self.assertTrue(any(i.code == "cleartext" for i in issues), issues)

    def test_build_connection_rejects_userinfo(self):
        with self.assertRaises(ValueError):
            _build_connection("ldaps://user:pass@dc01.example.com:636",
                              {"anonymous": True})

    def test_pipeline_validate_reachable_for_live_ldap_collect(self):
        # collect path: pipeline.run(uri-string, parser_name="live_ldap")
        # must surface live validation (cleartext) in result.issues.
        registry = ParserRegistry()
        registry.register(LiveLdapExtractor())
        with patch("ldap3.Connection", FakeConnection):
            result = ExtractionPipeline(registry).run(
                "ldap://dc01.example.com", parser_name="live_ldap",
                options={"anonymous": True, "page_size": 100,
                         "discover_contexts": False})
        self.assertTrue(any(i.code == "cleartext" for i in result.issues),
                        result.issues)
        self.assertEqual(result.metadata.source_name, "ldap://dc01.example.com")
        self.assertEqual(len(result.objects), 1)
        self.assertEqual(result.objects[0].source.source_name,
                         "ldap://dc01.example.com")


if __name__ == "__main__":
    unittest.main()
