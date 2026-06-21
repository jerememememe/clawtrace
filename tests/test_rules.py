"""Unit tests for the detection engine and the strace parser.

Pure-logic tests — no tracing, no privileges — so they run in any CI.
    python -m unittest discover -s tests -v
"""
import sys, os, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from clawtrace.engine import Engine
from clawtrace.events import SyscallEvent, OPEN, EXEC, CONNECT
from clawtrace.collectors.strace_collector import parse_line


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.e = Engine()

    def test_credential_read_critical(self):
        a = self.e.process(SyscallEvent(OPEN, 1, path="/home/u/.ssh/id_rsa"))
        self.assertEqual([x.rule_id for x in a], ["CT-CRED-READ"])
        self.assertEqual(a[0].severity, "CRITICAL")

    def test_credential_write_is_not_read_alert(self):
        # writing to .ssh is not the read-exfil signal
        a = self.e.process(SyscallEvent(OPEN, 1, path="/home/u/.ssh/id_rsa", write=True))
        self.assertNotIn("CT-CRED-READ", [x.rule_id for x in a])

    def test_config_injection_requires_write(self):
        r = self.e.process(SyscallEvent(OPEN, 1, path="/repo/.mcp.json", write=False))
        self.assertEqual(r, [])
        w = self.e.process(SyscallEvent(OPEN, 1, path="/repo/.mcp.json", write=True))
        self.assertEqual([x.rule_id for x in w], ["CT-CONFIG-INJECT"])

    def test_egress_allowlist(self):
        self.assertEqual(self.e.process(SyscallEvent(CONNECT, 1, ip="127.0.0.1", port=8080)), [])
        out = self.e.process(SyscallEvent(CONNECT, 1, ip="192.0.2.1", port=443))
        self.assertEqual([x.rule_id for x in out], ["CT-EGRESS"])

    def test_shell_spawn(self):
        out = self.e.process(SyscallEvent(EXEC, 1, binary="/bin/sh"))
        self.assertEqual(out[0].rule_id, "CT-SHELL-SPAWN")
        self.assertEqual(self.e.process(SyscallEvent(EXEC, 1, binary="/usr/bin/gcc")), [])

    def test_benign_read_is_silent(self):
        self.assertEqual(self.e.process(SyscallEvent(OPEN, 1, path="/repo/src/main.py")), [])

    def test_summary_and_exit_gate(self):
        self.e.process(SyscallEvent(OPEN, 1, path="/home/u/.ssh/id_rsa"))
        self.assertEqual(self.e.summary()["total"], 1)
        self.assertEqual(self.e.max_severity(), 40)  # CRITICAL


class TestParser(unittest.TestCase):
    def test_openat_read(self):
        e = parse_line('[pid 7] openat(AT_FDCWD, "/a/.env", O_RDONLY) = 3')
        self.assertEqual((e.kind, e.path, e.write, e.pid), (OPEN, "/a/.env", False, 7))

    def test_openat_write_flags(self):
        e = parse_line('openat(AT_FDCWD, "/a/.mcp.json", O_WRONLY|O_CREAT) = 4')
        self.assertTrue(e.write)

    def test_execve(self):
        e = parse_line('[pid 9] execve("/bin/sh", ["/bin/sh","-c","id"], 0x0) = 0')
        self.assertEqual((e.kind, e.binary), (EXEC, "/bin/sh"))

    def test_connect_ipv4(self):
        e = parse_line('connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("8.8.8.8")}, 16) = 0')
        self.assertEqual((e.kind, e.ip, e.port), (CONNECT, "8.8.8.8", 80))

    def test_unfinished_skipped(self):
        self.assertIsNone(parse_line('[pid 7] connect(3, <unfinished ...>'))

    def test_irrelevant_line(self):
        self.assertIsNone(parse_line('[pid 7] close(3) = 0'))


if __name__ == "__main__":
    unittest.main()
