"""End-to-end self-test: local lab + all 10 modules. 127.0.0.1 only."""
import sys

from isf.web_security.lab.vuln_lab import make_server
from isf.web_security.core.config import ScanConfig
from isf.web_security.runner import run_scan


def main():
    server, base = make_server(0)
    failures = []
    try:
        # Permission refusal: zero requests.
        before = server.request_count
        try:
            run_scan(ScanConfig(target=base + "/", permission=False))
            failures.append("permission refusal did not raise")
        except PermissionError:
            print("PASS permission refusal")
        if server.request_count != before:
            failures.append("permission refusal made requests")
        else:
            print("PASS permission refusal sent zero requests")

        cfg = ScanConfig(
            target=base + "/", permission=True, max_pages=30, timeout=10,
            cookie="session=user1", second_cookie="session=user2",
            allow_private=True,
            stored_submit_url=base + "/comment",
            stored_view_url=base + "/comments",
        )
        findings = run_scan(cfg)
        by_module = {}
        for f in findings:
            by_module.setdefault(f.module, []).append(f)
        for name in ("sqli", "xss", "csrf", "idor", "ssrf", "ssti",
                     "traversal", "misconfig", "api"):
            if by_module.get(name):
                print("PASS module %-10s %d finding(s)" % (name, len(by_module[name])))
            else:
                failures.append("no findings from module " + name)
        if by_module.get("smuggling"):
            conf = {f.confidence for f in by_module["smuggling"]}
            if conf <= {"possible", "likely"}:
                print("PASS module smuggling  %d configuration signal(s)"
                      % len(by_module["smuggling"]))
            else:
                failures.append("smuggling confidence not capped")
        else:
            print("INFO smuggling produced no signals")

        # Safe endpoints: no confirmed findings.
        for path, mods in (("/safe-search?q=apple", ["sqli", "xss"]),
                           ("/safe-render?name=Guest", ["ssti", "xss"]),
                           ("/safe-files?name=readme.txt", ["traversal"])):
            safe = run_scan(ScanConfig(target=base + path, permission=True,
                                       modules=mods, max_pages=1,
                                       allow_private=True))
            confirmed = [f for f in safe if f.confidence == "confirmed"]
            if confirmed:
                failures.append("safe endpoint %s confirmed: %s"
                                % (path, [f.title for f in confirmed]))
            else:
                print("PASS safe endpoint %s clean" % path)
        print("TOTAL findings: %d" % len(findings))
    finally:
        server.shutdown()
    if failures:
        for failure in failures:
            print("FAIL " + failure)
        return 1
    print("SELF-TEST PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
