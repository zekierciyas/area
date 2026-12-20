import contextlib
import io
import json
import os
import tempfile
import unittest

from area import cli

SCHEMA_DOC = os.path.join(os.path.dirname(__file__), "..", "schemas", "progress-events.md")
EVENTS = ("info", "rea", "warn", "error", "summary")


class ProgressJsonTests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def events(self, text):
        lines = [l for l in text.splitlines() if l.strip()]
        return [json.loads(l) for l in lines]      # every stderr line must be JSON

    def test_quick_scan_streams_only_json_events(self):
        d = tempfile.mkdtemp()
        apk = os.path.join(os.path.dirname(__file__), "..", "demo", "app", "vulnerable")
        code, out, err = self.run_cli("scan", apk, "--level", "quick", "--authorized",
                                      "--progress", "json", "-o", os.path.join(d, "s.json"))
        self.assertEqual(code, 0, err)
        events = self.events(err)
        self.assertTrue(events)
        self.assertTrue(all(e["event"] in EVENTS for e in events))
        self.assertEqual(events[-1]["event"], "summary")
        self.assertTrue(out.strip().startswith("wrote "))

    def test_errors_are_events_too(self):
        code, _, err = self.run_cli("scan", "nosuch.apk", "--level", "quick", "--authorized",
                                    "--progress", "json")
        self.assertEqual(code, 2)
        self.assertEqual(self.events(err)[-1], {"event": "error", "text": "target not found: nosuch.apk"})

    def test_contract_lists_every_event(self):
        with open(SCHEMA_DOC, encoding="utf-8") as f:
            text = f.read()
        for e in EVENTS:
            self.assertIn("`%s`" % e, text)
