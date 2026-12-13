import os
import subprocess
import sys
import unittest
from pathlib import Path

AD_ROOT = Path(__file__).resolve().parents[2]

_SCRIPT = r"""
import importlib.abc
import sys

class Blocker(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name == "ldap3" or name.startswith("ldap3."):
            raise ImportError(f"blocked {name}")
        if name == "dns" or name.startswith("dns."):
            raise ImportError(f"blocked {name}")
        return None

sys.meta_path.insert(0, Blocker())
for mod in list(sys.modules):
    if mod == "ldap3" or mod.startswith("ldap3.") or mod == "dns" or mod.startswith("dns."):
        del sys.modules[mod]

import directory_extractor.parsers.ldap.live as live
assert live.LiveLdapExtractor.name == "live_ldap", live.LiveLdapExtractor.name

import directory_extractor.parsers.dns_zone as dz
assert dz.DnsZoneExtractor.name == "dns_zone", dz.DnsZoneExtractor.name

import directory_extractor.parsers.ad_explorer as ae
assert ae.AdExplorerExtractor.name == "adexplorer_snapshot"
assert "ad_snapshot_standalone" not in sys.modules, "standalone loaded at import"

from directory_extractor.cli import build_registry
names = build_registry().names()
assert "live_ldap" in names and "dns_zone" in names and "adexplorer_snapshot" in names, names
assert "ad_snapshot_standalone" not in sys.modules
print("lazy-imports-ok")
"""


class TestLazyImports(unittest.TestCase):
    def test_modules_import_without_ldap3_dnspython_or_standalone(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(AD_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [sys.executable, "-c", _SCRIPT],
            capture_output=True, text=True, env=env, cwd=str(AD_ROOT),
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("lazy-imports-ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
