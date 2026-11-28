import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "demo"))

from area.scan import run_scan  # noqa: E402
import samples  # noqa: E402


class SampleTests(unittest.TestCase):
    def test_each_sample_matches_its_ground_truth(self):
        out = tempfile.mkdtemp()
        paths = samples.build(out)
        self.assertEqual(sorted(os.path.basename(p) for p in paths), sorted(samples.SAMPLES))
        for p in paths:
            want = samples.SAMPLES[os.path.basename(p)]
            r = run_scan(p, authorized=True)
            ids = {f.id for f in r.findings}
            for must in want["must"]:
                self.assertIn(must, ids, "%s should report %s" % (os.path.basename(p), must))
            if want["clean"]:
                loud = [f.id for f in r.findings if f.severity.value != "info"]
                self.assertEqual(loud, [], os.path.basename(p))
                self.assertEqual(r.to_dict()["score"]["grade"], "A", os.path.basename(p))
            else:
                self.assertEqual(r.to_dict()["score"]["grade"], "F", os.path.basename(p))


if __name__ == "__main__":
    unittest.main()
