import unittest

from directory_extractor.core.event_ids import (
    ENCYCLOPEDIA_URL_TEMPLATE,
    EVENT_ID_INFO,
    encyclopedia_url,
    event_name,
)


class TestEventIds(unittest.TestCase):
    def test_known_security_event_names(self):
        self.assertEqual(event_name(4625), "An account failed to log on")
        self.assertEqual(event_name(4624), "An account was successfully logged on")
        self.assertEqual(event_name("4672"),
                         "Special privileges assigned to new logon")

    def test_manual_system_and_sysmon_ids(self):
        self.assertIn("service was installed", event_name(7045))
        self.assertIn("script block", event_name(4104).lower())
        self.assertTrue(event_name(1).startswith("ProcessCreate"))
        self.assertTrue(event_name(22).startswith("DNSQuery"))

    def test_unknown_and_invalid_ids(self):
        self.assertIsNone(event_name(999999))
        self.assertIsNone(event_name(None))
        self.assertIsNone(event_name(""))
        self.assertIsNone(event_name("not-a-number"))
        self.assertIsNone(encyclopedia_url(999999))

    def test_encyclopedia_url(self):
        self.assertEqual(
            encyclopedia_url(4625),
            ENCYCLOPEDIA_URL_TEMPLATE.format(event_id=4625))
        self.assertTrue(encyclopedia_url(4625).endswith("eventid=4625"))

    def test_coverage_is_broad(self):
        self.assertGreater(len(EVENT_ID_INFO), 400)


if __name__ == "__main__":
    unittest.main()
