"""Fixed tool registry. The model picks a name; it never supplies arguments."""
import fcntl
import os
import stat
from pathlib import Path
import subprocess
import tempfile
import time

import policy
from policy import ROOT

CODE_ROOT = Path(__file__).resolve().parent.parent

# name: (tier, argument style, description)
MODULES = {
    "fingerprint": ("discovery", "label_url", "identify the technology stack"),
    "wafw00f": ("discovery", "url_label", "detect a web application firewall"),
    "tls": ("discovery", "host_label", "check TLS configuration"),
    "corsy": ("discovery", "label_live", "check CORS configuration"),
    "naabu": ("discovery", "label", "port scan the workspace's in-scope hosts"),
    "amass": ("discovery", "host_label", "enumerate subdomains"),
    "recon": ("active", "host_label", "full recon, including optional nuclei scanning"),
    "scan": ("active", "label", "nmap, ffuf and arjun on the workspace's in-scope hosts"),
    "wpscan": ("active", "url_label", "WordPress scan"),
    "xsstrike": ("active", "urls_gf_xss", "XSS testing of candidate URLs"),
    "dalfox": ("active", "urls_gf_xss", "XSS testing of candidate URLs"),
    "sstimap": ("active", "urls_urls", "template injection testing"),
    "nikto": ("active", "host_label", "bounded Nikto checks on one HTTPS host (port 443)"),
}
# Auth is an operator-only execution choice. It is deliberately kept out of
# MODULES so the model-facing names, descriptions and parameters do not change.
AUTH_CAPABLE = frozenset({"recon", "scan", "wpscan", "xsstrike", "dalfox", "sstimap", "nikto"})
# sqlmap, commix, brute and crack are deliberately absent: run them by hand.


class WorkspaceBusy(Exception):
    """Another process currently owns this workspace's AI execution lock."""


class WorkspaceLock:
    """A persistent lock file whose flock follows the running module across exec."""

    def __init__(self, label):
        policy.validate_label(label)
        self.path = ROOT / "private" / "ai" / "locks" / (label + ".lock")
        self.fd = None

    def __enter__(self):
        directory = self.path.parent
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if directory.is_symlink():
            raise OSError("workspace lock directory must not be a symlink")
        if not hasattr(os, "O_NOFOLLOW"):
            raise OSError("O_NOFOLLOW is unavailable; refusing an unsafe workspace lock")
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
        fd = os.open(self.path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("workspace lock is not a regular file")
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise WorkspaceBusy from exc
            # run_with_stop forks and execs the module. Keep this descriptor
            # across exec so the module retains the flock if the agent dies.
            os.set_inheritable(fd, True)
            self.fd = fd
            return self
        except BaseException:
            os.close(fd)
            raise

    def __exit__(self, exc_type, exc, traceback):
        if self.fd is not None:
            # Do not issue LOCK_UN: the child module shares this open-file
            # description and must keep the lock until its own descriptor closes.
            os.close(self.fd)
            self.fd = None
        # The lock file is deliberately persistent and is never unlinked.
        return False


class Runner:
    def __init__(self, label, host, ask=input, autonomous=False):
        self.label, self.host, self.ask = label, host, ask
        self.autonomous = bool(autonomous)

    @staticmethod
    def _stage_failure_detail(stage_dir):
        for log_path in (stage_dir / "stage.log", stage_dir / "module.log",
                         stage_dir / "stdout.log", stage_dir.parent / "stdout.log"):
            try:
                if not log_path.is_file() or log_path.is_symlink():
                    continue
                from findings import redact
                for line in reversed(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]):
                    safe = redact(line.strip(), 180)
                    if safe and not safe.startswith("==="):
                        return safe
            except OSError:
                continue
        return "No safe diagnostic was recorded; inspect the HUNT run log."

    def add_finding_to_report(self, finding_id, title, asset, severity):
        """Append one finding using report.sh; status is deliberately not an argument."""
        script = (
            'source "$HUNT_CODE_ROOT/core/common.sh"\n'
            'source "$HUNT_CODE_ROOT/core/logging.sh"\n'
            'source "$HUNT_CODE_ROOT/core/report.sh"\n'
            'report_init "$1" >/dev/null\n'
            'report_add_finding "$@"\n'
        )
        env = {
            **policy.module_environment(),
            "HUNT_ROOT": str(ROOT),
            "HUNT_CODE_ROOT": str(CODE_ROOT),
        }
        try:
            result = subprocess.run(
                [policy.trusted_bash_path(), "-c", script, "hunt-report",
                 self.label, finding_id, title, asset, severity],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired, SystemExit) as exc:
            return False, str(exc)
        if result.returncode:
            return False, (result.stderr.strip() or "report.sh returned a non-zero status")[:300]
        return True, ""

    def run(self, name):
        if name not in MODULES:
            return "Refused: that tool is not available to the agent."
        tier, style, purpose = MODULES[name]
        if policy.configured_stop_file().exists():
            return "Refused: the STOP switch is active."
        try:
            policy.scope_check(self.host)
        except SystemExit as exc:
            return f"Refused: {exc}"

        try:
            lock = WorkspaceLock(self.label)
            with lock:
                return self._run_locked(name, tier, style, purpose)
        except WorkspaceBusy:
            return "Refused: another HUNT AI run already holds this workspace lock."
        except OSError as exc:
            return f"Refused: could not safely acquire the workspace lock ({exc})."

    def _run_locked(self, name, tier, style, purpose):
        os.makedirs(ROOT / "private" / "ai", mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "private" / "ai") as tmp:
            url, args, count = f"https://{self.host}", [], None
            if style == "label_url":
                args = [self.label, url]
            elif style == "url_label":
                args = [url, self.label]
            elif style == "host_label":
                args = [self.host, self.label]
            elif style == "label":
                args = [self.label]
            else:
                source = {"label_live": "live.txt", "urls_gf_xss": "gf_xss.txt", "urls_urls": "urls.txt"}[style]
                path = ROOT / "targets" / self.label / "recon" / source
                if not path.is_file():
                    return f"Cannot run: {source} is missing. Recon is needed first."
                urls = policy.filter_target_urls(path, self.host)
                if not urls:
                    return f"Cannot run: no URLs in {source} match {self.host}."
                filtered = os.path.join(tmp, "urls.txt")
                with open(filtered, "w", encoding="utf-8") as stream:
                    stream.write("\n".join(urls) + "\n")
                args, count = [self.label, filtered], len(urls)

            rate = os.environ.get("MAX_HTTP_RATE", "module default")
            summary = (f"Target: {self.host} | workspace: {self.label} | "
                       f"URLs: {count or 'set by module'} | rate: {rate}")

            if not self.autonomous:
                print(f"\nApproval needed: {name} ({tier}) - {purpose}")
                print(summary)

            # Autonomous mode reuses only a complete session bound to this host.
            if name in AUTH_CAPABLE and policy.session_exists(self.label, self.host):
                if self.autonomous:
                    args.append("--auth")
                    print(summary + " | authentication: saved session will be used")
                else:
                    choice = self.ask(
                        "A saved session exists for this host. Use it for this run? "
                        "Type USE SESSION to include it, or press Enter to run without it: "
                    )
                    if choice.strip() == "USE SESSION":
                        args.append("--auth")
                        print(summary + " | authentication: saved session will be used")

            if not self.autonomous:
                if self.ask("Type APPROVE to run this tool once: ").strip() != "APPROVE":
                    return "The operator declined. Do not request this tool again unless asked."

            command = [policy.trusted_bash_path(), str(ROOT / "modules" / f"{name}.sh"), *args]
            env = {**policy.module_environment(), "HUNT_ROOT": str(ROOT),
                   "HUNT_STOP_FILE": str(policy.configured_stop_file()),
                   "HUNT_AI_AUTONOMOUS": "1" if self.autonomous else "0"}
            runs_root = ROOT / "runs" / self.label
            before = {p.name for p in runs_root.iterdir() if p.is_dir()} if runs_root.is_dir() else set()
            started = time.time()
            code = policy.run_with_stop(command, env)
            new_runs = sorted(
                (p for p in runs_root.iterdir() if p.is_dir() and p.name not in before),
                key=lambda p: p.stat().st_mtime,
            ) if runs_root.is_dir() else []
            failures = []
            for run_dir in new_runs:
                try:
                    stage_dirs = sorted(p for p in run_dir.iterdir() if p.is_dir())
                except OSError:
                    continue
                for stage_dir in stage_dirs:
                    try:
                        status = (stage_dir / ".status").read_text(encoding="utf-8").strip()
                    except OSError:
                        continue
                    if status.startswith("FAILED"):
                        failures.append(f"{stage_dir.name} stage failed ({status}). "
                                        f"Reason: {self._stage_failure_detail(stage_dir)}")
            elapsed = int(time.time() - started)
            if code:
                reason = failures[0] if failures else (
                    f"Module exited with status {code}; no safe diagnostic was recorded."
                )
                return f"{name} failed with status {code} after {elapsed}s. Reason: {reason}"
            if failures:
                return f"{name} exited with status 0 after {elapsed}s, but " + "; ".join(failures[:3])
            return f"{name} exited with status 0 after {elapsed}s."
