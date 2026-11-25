import io
import json
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from area import ui  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class FakeTty(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def term(stream=None, **kw):
    clock = Clock()
    kw.setdefault("sleep", clock.sleep)
    kw.setdefault("clock", clock)
    return ui.Term(stream if stream is not None else io.StringIO(), **kw), clock


class FrameTests(unittest.TestCase):
    def test_radar_frames_have_a_fixed_size_and_move(self):
        a, b = ui.radar_frame(0), ui.radar_frame(5)
        for f in (a, b):
            self.assertEqual(len(f), ui.RADAR_H)
            self.assertTrue(all(len(r) == ui.RADAR_W for r in f))
        self.assertNotEqual(a, b)
        self.assertEqual(ui.radar_frame(3), ui.radar_frame(3))  # deterministic
        self.assertTrue(any(c in "".join(a) for c in "░▒▓█"))

    def test_ascii_frames_use_no_unicode(self):
        for tick in (0, 4, 9):
            text = "".join(ui.radar_frame(tick, unicode_ok=False)) + "".join(ui.check_frame(False))
            self.assertTrue(text.isascii(), tick)

    def test_check_frame_has_a_mark_and_no_sweep(self):
        f = ui.check_frame()
        self.assertIn("✔", "".join(f))
        self.assertNotIn("█", "".join(f))
        self.assertEqual(len(f), ui.RADAR_H)

    def test_wordmark_fits_a_terminal(self):
        for lines in (ui.WORDMARK, ui.WORDMARK_ASCII):
            self.assertLessEqual(max(len(l) for l in lines), 40)
        self.assertEqual(len(set(len(l) for l in ui.WORDMARK)), 1)


class ModeTests(unittest.TestCase):
    def test_pipe_means_lines_and_tty_means_rich(self):
        self.assertEqual(ui.Term(io.StringIO()).mode, "lines")
        self.assertEqual(ui.Term(FakeTty()).mode, "rich")

    def test_env_overrides_the_mode(self):
        with mock.patch.dict(os.environ, {"AREA_PROGRESS": "json"}):
            self.assertEqual(ui.Term(FakeTty()).mode, "json")
        with mock.patch.dict(os.environ, {"AREA_PROGRESS": "rich"}):
            self.assertEqual(ui.Term(io.StringIO()).mode, "lines")  # a pipe cannot animate

    def test_color_rules(self):
        self.assertFalse(ui.Term(io.StringIO()).color)
        self.assertTrue(ui.Term(FakeTty()).color)
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(ui.Term(FakeTty()).color)
        with mock.patch.dict(os.environ, {"AREA_COLOR": "always"}):
            self.assertTrue(ui.Term(io.StringIO()).color)
        with mock.patch.dict(os.environ, {"AREA_COLOR": "never"}):
            self.assertFalse(ui.Term(FakeTty()).color)
        self.assertEqual(ui.Term(io.StringIO()).c("x", "red"), "x")

    def test_animation_can_be_switched_off(self):
        with mock.patch.dict(os.environ, {"AREA_NO_ANIM": "1"}):
            self.assertFalse(ui.Term(FakeTty()).anim)
        with mock.patch.dict(os.environ, {"CI": "true"}):
            self.assertFalse(ui.Term(FakeTty()).anim)


class StepTests(unittest.TestCase):
    def test_lines_mode_prints_start_and_result(self):
        s = io.StringIO()
        t, clock = term(s, mode="lines", unicode_ok=True)
        with t.step("check the manifest") as st:
            clock.t += 2.5
            st.update("12 files")
        out = s.getvalue().splitlines()
        self.assertEqual(out[0], "● check the manifest")
        self.assertRegex(out[-1], r"^✔ check the manifest \(2\.5s\)")
        self.assertFalse(ANSI.search(s.getvalue()))

    def test_failure_is_reported(self):
        s = io.StringIO()
        t, _ = term(s, mode="lines", unicode_ok=True)
        with self.assertRaises(ValueError):
            with t.step("break"):
                raise ValueError("x")
        self.assertIn("✘ break", s.getvalue())
        s2 = io.StringIO()
        t2, _ = term(s2, mode="lines", unicode_ok=True)
        with t2.step("soft") as st:
            st.fail("could not read")
        self.assertIn("✘ soft", s2.getvalue())
        self.assertIn("could not read", s2.getvalue())
        self.assertEqual(s2.getvalue().count("✘"), 1)  # finishing twice prints once

    def test_ascii_glyphs(self):
        s = io.StringIO()
        t, _ = term(s, mode="lines", unicode_ok=False)
        with t.step("plain"):
            pass
        self.assertTrue(s.getvalue().isascii())
        self.assertIn("OK plain", s.getvalue())

    def test_heartbeat_with_a_turning_glyph_in_lines_mode(self):
        s = io.StringIO()
        clock = Clock()
        t = ui.Term(s, mode="lines", clock=clock, sleep=clock.sleep, heartbeat=0.2)
        with t.step("slow step") as st:
            st.update("decompiling")
            clock.t += 5
            import time as _t
            _t.sleep(1.4)  # let the heartbeat thread run once
        out = s.getvalue()
        self.assertRegex(out, r"still running \(5s\): decompiling")

    def test_json_mode_prints_one_object_per_event(self):
        s = io.StringIO()
        t, clock = term(s, mode="json")
        with t.step("scan"):
            clock.t += 1
        events = [json.loads(l) for l in s.getvalue().splitlines()]
        self.assertEqual([e["event"] for e in events], ["start", "done"])
        self.assertEqual(events[1]["step"], "scan")
        t.info("hello")
        t.warn("careful")
        self.assertEqual(json.loads(s.getvalue().splitlines()[-1])["event"], "warn")

    def test_rich_mode_animates_and_ends_clean(self):
        s = FakeTty()
        clock = Clock()
        t = ui.Term(s, mode="rich", anim=True, clock=clock, sleep=clock.sleep)
        import time as _t
        with t.step("working") as st:
            st.update("half way")
            _t.sleep(0.3)
        raw = s.getvalue()
        self.assertIn("\x1b[?25l", raw)  # cursor hidden while it spins
        self.assertIn("\x1b[?25h", raw)  # and shown again
        self.assertIn("working", raw)
        self.assertTrue(raw.rstrip().endswith("s)") or "✔" in raw)
        plain = ANSI.sub("", raw).replace("\r", "\n")
        self.assertIn("✔ working", plain)


class ScreenTests(unittest.TestCase):
    def test_banner_in_each_mode(self):
        s = io.StringIO()
        t, _ = term(s, mode="lines")
        t.banner()
        self.assertEqual(s.getvalue().strip(), "AREA - " + ui.TAGLINE)
        s = FakeTty()
        t, _ = term(s, mode="rich", anim=False)
        t.banner()
        plain = ANSI.sub("", s.getvalue())
        self.assertIn("██████", plain)
        self.assertIn(ui.TAGLINE, plain)
        s = io.StringIO()
        t, _ = term(s, mode="json")
        t.banner()
        self.assertEqual(s.getvalue(), "")

    def test_success_without_animation_is_a_plain_message(self):
        s = io.StringIO()
        t, _ = term(s, mode="lines", unicode_ok=True)
        t.success("AREA is ready", ["run: area doctor"])
        self.assertEqual(s.getvalue().splitlines(), ["✔ AREA is ready", "  run: area doctor"])

    def test_success_animation_draws_frames_and_the_wordmark(self):
        s = FakeTty()
        t, clock = term(s, mode="rich", anim=True)
        t.success("AREA is ready", ["next: area scan"])
        raw = s.getvalue()
        self.assertGreater(raw.count("\x1b[11A"), 30)  # the radar redraws in place
        plain = ANSI.sub("", raw)
        self.assertIn("✔ AREA is ready", plain)
        self.assertIn("██╔══██╗", plain)
        self.assertGreater(clock.t, 1.0)  # it took a moment, as an animation should

    def test_success_json(self):
        s = io.StringIO()
        t, _ = term(s, mode="json")
        t.success("done")
        self.assertEqual(json.loads(s.getvalue())["event"], "success")


class PromptTests(unittest.TestCase):
    def test_choose_returns_the_default_on_enter_and_retries_on_junk(self):
        s = io.StringIO()
        t, _ = term(s, mode="lines")
        answers = iter(["", ])
        self.assertEqual(t.choose("Level?", ["quick", "standard", "deep"], 1, lambda p: next(answers)), 1)
        answers = iter(["x", "9", "3"])
        self.assertEqual(t.choose("Level?", ["quick", "standard", "deep"], 1, lambda p: next(answers)), 2)
        self.assertIn("type a number from 1 to 3", s.getvalue())
        self.assertIn("(default)", s.getvalue())

    def test_confirm(self):
        t, _ = term(mode="lines")
        for raw, default, want in (("", False, False), ("", True, True), ("y", False, True),
                                   ("YES", False, True), ("n", True, False), ("evet", False, True)):
            self.assertEqual(t.confirm("ok?", default, lambda p, r=raw: r), want, (raw, default))

    def test_interactive_needs_a_terminal_and_allows_opt_out(self):
        t, _ = term(FakeTty(), mode="rich")
        self.assertTrue(t.interactive(FakeTty()))
        self.assertFalse(t.interactive(io.StringIO()))
        with mock.patch.dict(os.environ, {"AREA_NO_INPUT": "1"}):
            self.assertFalse(t.interactive(FakeTty()))
        t2, _ = term(io.StringIO(), mode="lines")
        self.assertFalse(t2.interactive(FakeTty()))


if __name__ == "__main__":
    unittest.main()
