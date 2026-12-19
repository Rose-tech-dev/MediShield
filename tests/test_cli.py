import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def invoke(self, command, payload):
        return subprocess.run(
            [sys.executable, str(ROOT / "medishield_cli.py"), command, "--request-stdin", "--json"],
            input=json.dumps(payload), text=True, capture_output=True, timeout=10, cwd=ROOT,
        )

    def test_json_stdin_transport(self):
        result = self.invoke("inject", {"input": "admin' OR 1=1--"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreater(json.loads(result.stdout)["summary"]["total"], 0)

    def test_stdin_rejects_non_string_input(self):
        result = self.invoke("inject", {"input": {"unexpected": "object"}})
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)

    def test_stdin_rejects_file_access(self):
        result = self.invoke("data", {"file": "README.md"})
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
