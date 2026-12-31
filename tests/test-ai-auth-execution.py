import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(tempfile.mkdtemp(prefix="hunt-ai-auth-test-"))
os.environ["HUNT_ROOT"] = str(ROOT)
os.environ.pop("HUNT_STOP_FILE", None)
os.environ.pop("HUNT_SCOPE_FILE", None)
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ai"))
import tools  # noqa: E402

HOST = "app.example.com"


def write(relative, content):
    path = ROOT / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def save_session(host=HOST):
    write("private/sessions/data/t.age", "encrypted-session-placeholder")
    write("private/sessions/metadata/t.meta",
          f"label=t\nhost={host}\npayload_version=1\n")


class AuthExecutionTests(unittest.TestCase):
    def setUp(self):
        for child in ROOT.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        write("config/scope.txt", HOST + "\n")
        write("targets/t/recon/gf_xss.txt", f"https://{HOST}/x?q=1\n")
        write("targets/t/recon/urls.txt", f"https://{HOST}/x?q=1\n")
        self.commands = []
        self.output = io.StringIO()
        self.run_patch = patch.object(
            tools.policy, "run_with_stop",
            side_effect=lambda command, env: self.commands.append(list(command)) or 0,
        )
        self.run_patch.start()
        self.addCleanup(self.run_patch.stop)

    def run_tool(self, name, answers):
        prompts = []
        answer_iter = iter(answers)
        runner = tools.Runner(
            "t", HOST,
            ask=lambda prompt: prompts.append(prompt) or next(answer_iter),
        )
        with contextlib.redirect_stdout(self.output):
            result = runner.run(name)
        return result, prompts

    def test_no_session_keeps_existing_single_approval_flow(self):
        result, prompts = self.run_tool("dalfox", ["APPROVE"])
        self.assertIn("status 0", result)
        self.assertEqual(len(prompts), 1)
        self.assertIn("APPROVE", prompts[0])
        self.assertNotIn("saved session", self.output.getvalue())
        self.assertNotIn("--auth", self.commands[-1])

    def test_valid_session_declined_runs_without_auth(self):
        save_session()
        result, prompts = self.run_tool("dalfox", ["", "APPROVE"])
        self.assertIn("status 0", result)
        self.assertEqual(len(prompts), 2)
        self.assertIn("USE SESSION", prompts[0])
        self.assertIn("APPROVE", prompts[1])
        self.assertNotIn("--auth", self.commands[-1])
        self.assertNotIn("authentication: saved session will be used", self.output.getvalue())

    def test_valid_session_confirmed_is_in_command_and_approval_summary(self):
        save_session()
        result, prompts = self.run_tool("dalfox", ["USE SESSION", "APPROVE"])
        self.assertIn("status 0", result)
        self.assertEqual(len(prompts), 2)
        self.assertIn("--auth", self.commands[-1])
        self.assertIn("authentication: saved session will be used", self.output.getvalue())

    def test_session_bound_to_different_host_is_not_offered(self):
        save_session("other.example.com")
        result, prompts = self.run_tool("dalfox", ["APPROVE"])
        self.assertIn("status 0", result)
        self.assertEqual(len(prompts), 1)
        self.assertNotIn("USE SESSION", " ".join(prompts))
        self.assertNotIn("--auth", self.commands[-1])

    def test_non_auth_capable_tool_never_offers_session(self):
        save_session()
        result, prompts = self.run_tool("wafw00f", ["APPROVE"])
        self.assertIn("status 0", result)
        self.assertEqual(len(prompts), 1)
        self.assertNotIn("USE SESSION", " ".join(prompts))
        self.assertNotIn("--auth", self.commands[-1])

    def test_all_six_auth_capable_tools_receive_auth_only_after_operator_choice(self):
        save_session()
        for name in ("recon", "scan", "wpscan", "xsstrike", "dalfox", "sstimap"):
            with self.subTest(tool=name):
                before = len(self.commands)
                self.run_tool(name, ["USE SESSION", "APPROVE"])
                self.assertEqual(len(self.commands), before + 1)
                self.assertIn("--auth", self.commands[-1])

    def test_model_tool_registry_is_unchanged_and_has_no_auth_parameter(self):
        self.assertEqual(
            set(tools.MODULES),
            {"fingerprint", "wafw00f", "tls", "corsy", "naabu", "amass",
             "recon", "scan", "wpscan", "xsstrike", "dalfox", "sstimap", "nikto"},
        )
        self.assertEqual(
            tools.AUTH_CAPABLE,
            frozenset({"recon", "scan", "wpscan", "xsstrike", "dalfox", "sstimap", "nikto"}),
        )


if __name__ == "__main__":
    unittest.main()
