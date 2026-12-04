import os, subprocess, sys, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@unittest.skipIf(os.name == "nt", "Windows reports a closed pipe differently")
class ClosedPipe(unittest.TestCase):
    def test_reader_that_stops_early_causes_no_traceback(self):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        p = subprocess.Popen([sys.executable, "-m", "ruleglass", *["analyze", "examples/web-host.rules"]], cwd=ROOT, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()                      # the reader has gone before anything is written
        err = p.stderr.read().decode(errors="replace")
        p.stderr.close()
        p.wait(timeout=60)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("Broken pipe", err)
        self.assertEqual(p.returncode, 141, err)


if __name__ == "__main__":
    unittest.main()
