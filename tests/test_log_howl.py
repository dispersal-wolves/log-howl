import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from log_howl import Rule, Suppressor, TailState, main, match_line, read_complete_lines, redact_line


class LogHowlTests(unittest.TestCase):
    def test_matches_and_redacts(self):
        rules = [Rule("failed-login", "warning", re.compile("failed", re.I))]
        events = match_line(Path("auth.log"), "Failed login token=secret-value", rules)
        self.assertEqual(events[0]["rule"], "failed-login")
        self.assertNotIn("secret-value", events[0]["message"])

    def test_redacts_authorization_scheme_values(self):
        for line in ("Authorization: Bearer abc123", "authorization=Basic dXNlcjpwYXNz"):
            redacted = redact_line(line)
            self.assertIn("[REDACTED]", redacted)
            self.assertNotIn("abc123", redacted)
            self.assertNotIn("dXNlcjpwYXNz", redacted)

    def test_rejects_plain_http_webhook_at_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "app.log")
            log.write_text("", encoding="utf-8")
            config = Path(tmp, "rules.json")
            config.write_text(json.dumps({
                "files": [str(log)],
                "webhook": "http://example.invalid/hook",
                "rules": [{"name": "any", "pattern": "x"}],
            }), encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["watch", "--config", str(config)]), 2)
            self.assertIn("HTTPS", err.getvalue())

    def scan(self, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "auth.log")
            log.write_text(
                "sshd: Failed password for root token=hunter2\n"
                "sshd: session opened for user wolf\n"
                "sshd: Failed password for root token=hunter2\n",
                encoding="utf-8",
            )
            config = Path(tmp, "rules.json")
            config.write_text(json.dumps({
                "files": [str(log)],
                "rules": [
                    {"name": "failed-login", "severity": "warning", "pattern": "failed password"},
                    {"name": "new-session", "severity": "notice", "pattern": "session opened"},
                ],
            }), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = main(["scan", "--config", str(config), *extra])
            return code, out.getvalue()

    def test_scan_json_prints_one_document_with_alerts(self):
        code, output = self.scan("--format", "json", "--strict")
        self.assertEqual(code, 1)
        report = json.loads(output)
        self.assertEqual(report["schema"], "dispersal-wolves/log-howl-scan/v1")
        self.assertEqual(report["summary"], {"alerts": 2})
        self.assertEqual([item["rule"] for item in report["findings"]], ["failed-login", "new-session"])
        first = report["findings"][0]
        self.assertEqual((first["severity"], first["source"]), ("warning", "auth.log"))
        self.assertNotIn("hunter2", first["message"])
        self.assertTrue(first["time"])

    def test_scan_lines_format_is_unchanged(self):
        code, output = self.scan()
        self.assertEqual(code, 0)
        lines = [json.loads(line) for line in output.splitlines()]
        self.assertEqual([line.get("rule") for line in lines[:-1]], ["failed-login", "new-session"])
        self.assertEqual(lines[0]["schema"], "dispersal-wolves/log-howl-event/v1")
        self.assertEqual(lines[-1], {"summary": {"alerts": 2}})

    def test_tail_waits_for_complete_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "app.log")
            log.write_bytes(b"")
            state = TailState.at_end(log)
            with log.open("ab") as handle:
                handle.write(b"first\nsec")
            self.assertEqual(read_complete_lines(log, state), ["first"])
            with log.open("ab") as handle:
                handle.write(b"ond\n")
            self.assertEqual(read_complete_lines(log, state), ["second"])

    def test_tail_restarts_on_replaced_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "app.log")
            log.write_bytes(b"old line\n")
            state = TailState.at_end(log)
            log.rename(Path(tmp, "app.log.1"))
            log.write_bytes(b"new file grew past the old offset\n")
            self.assertEqual(read_complete_lines(log, state), ["new file grew past the old offset"])

    def test_suppresses_within_window(self):
        suppressor = Suppressor(60)
        self.assertTrue(suppressor.permits("x", now=1))
        self.assertFalse(suppressor.permits("x", now=2))
        self.assertTrue(suppressor.permits("x", now=62))


if __name__ == "__main__":
    unittest.main()
