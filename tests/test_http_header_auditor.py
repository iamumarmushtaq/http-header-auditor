import os
import unittest

import http_header_auditor

HERE = os.path.dirname(__file__)
EX = os.path.join(HERE, "..", "examples")


def load(name):
    with open(os.path.join(EX, name)) as fh:
        return http_header_auditor.parse_headers(fh.read())


class HeaderfangTests(unittest.TestCase):
    def test_parse_last_block_wins(self):
        h = http_header_auditor.parse_headers("HTTP/1.1 301 Moved\nLocation: /x\n\nHTTP/1.1 200 OK\nX-A: 1\n")
        self.assertEqual(h, {"x-a": "1"})

    def test_hardened_gets_a(self):
        score, letter = http_header_auditor.grade(http_header_auditor.check(load("hardened.txt")))
        self.assertEqual((score, letter), (100, "A"))

    def test_weak_findings(self):
        findings = http_header_auditor.check(load("weak.txt"))
        ids = {f["id"] for f in findings if f["level"] != "pass"}
        self.assertTrue({"csp", "hsts", "framing", "nosniff", "leak", "cookie"} <= ids)
        self.assertEqual(http_header_auditor.grade(findings)[1], "F")

    def test_empty_headers_fail(self):
        self.assertEqual(http_header_auditor.grade(http_header_auditor.check({}))[1], "F")

    def test_fetch_rejects_other_schemes(self):
        with self.assertRaises(ValueError):
            http_header_auditor.fetch("file:///etc/passwd")

    def test_exit_codes(self):
        self.assertEqual(http_header_auditor.main([os.path.join(EX, "hardened.txt")]), 0)
        self.assertEqual(http_header_auditor.main([os.path.join(EX, "weak.txt")]), 1)


if __name__ == "__main__":
    unittest.main()
