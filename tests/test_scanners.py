import unittest
from pathlib import Path

from sbom_tool.scanners import scan_package_lock, scan_requirements

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample"


class NpmTests(unittest.TestCase):
    def setUp(self):
        self.c, self.d, self.direct = scan_package_lock(SAMPLE / "package-lock.json")

    def test_components_and_scoped_purl(self):
        self.assertEqual(len(self.c), 5)
        self.assertIn("pkg:npm/%40babel/core@7.23.0", self.c)

    def test_dev_scope_optional(self):
        self.assertEqual(self.c["pkg:npm/jest@29.7.0"]["scope"], "optional")

    def test_nested_resolution(self):
        self.assertEqual(self.d["pkg:npm/express@4.18.2"], {"pkg:npm/accepts@1.3.7"})

    def test_sri_hash(self):
        h = self.c["pkg:npm/express@4.18.2"]["hashes"][0]
        self.assertEqual(h, {"alg": "SHA-1", "content": "00" * 20})

    def test_direct(self):
        self.assertEqual(len(self.direct), 3)


class PipTests(unittest.TestCase):
    def setUp(self):
        self.c, _, self.direct = scan_requirements(SAMPLE / "requirements.txt")

    def test_names_normalized_and_recursive(self):
        self.assertIn("pkg:pypi/django-rest-framework@3.14.0", self.c)
        self.assertIn("pkg:pypi/pyyaml@6.0.1", self.c)

    def test_unpinned_has_no_version(self):
        flask = self.c["pkg:pypi/flask"]
        self.assertNotIn("version", flask)
        self.assertEqual(flask["properties"][0]["value"], ">=2.0")

    def test_hash_continuation(self):
        self.assertEqual(self.c["pkg:pypi/requests@2.31.0"]["hashes"][0]["alg"], "SHA-256")


if __name__ == "__main__":
    unittest.main()
