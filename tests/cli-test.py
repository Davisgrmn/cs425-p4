#!/usr/bin/env python3
"""Exercise the executable's CLI, supplied fixtures, and file error handling."""
from pathlib import Path
import subprocess
import sys
import tempfile

APP = str(Path(sys.argv[1]).resolve())


def run(*args, status=0):
    result = subprocess.run([APP, *map(str, args)], capture_output=True, text=True)
    assert result.returncode == status, (args, result.returncode, result.stderr)
    return result


assert run().stdout.startswith("Usage: myapp [-s] <capture>\n")
for args in [("-x",), ("-s",), ("a", "b"), ("-s", "a", "b")]:
    assert "Usage:" in run(*args, status=1).stderr
assert "frame 1:" in run("/no/such/cs425-capture.pcap", status=2).stderr

normal = run("day-in-the-life.pcap")
assert not normal.stderr
assert normal.stdout == run("day-in-the-life-be.pcap").stdout
assert normal.stdout.count("cksum=bad") == 1
assert "15 0.097004 TCP" in normal.stdout
summary = run("-s", "day-in-the-life.pcap").stdout
assert not summary.startswith("\n") and len(summary.splitlines()) == 5
assert normal.stdout.split("\n\n", 1)[1] == summary
assert run("-s", "day-in-the-life-be.pcap").stdout == summary
assert run("-s", "snaplen.pcap").stdout == summary
assert "len=1460 cksum=partial" in run("snaplen.pcap").stdout
assert run("malformed.pcap").stdout == Path("malformed.txt").read_text()

truncated = run("truncated.pcap", status=2)
assert len(truncated.stdout.splitlines()) == 12
assert "packets=" not in truncated.stdout and "frame 13:" in truncated.stderr
assert run("-s", "truncated.pcap", status=2).stdout == ""

data = Path("day-in-the-life.pcap").read_bytes()
with tempfile.TemporaryDirectory(prefix="cs425-p4-cli-") as temp:
    path = Path(temp) / "input.pcap"
    for length in [0, 7, 23, 25, 39, 41]:
        path.write_bytes(data[:length])
        result = run(path, status=2)
        assert "frame 1:" in result.stderr and result.stdout == ""
    cases = [
        (b"\x0a\x0d\x0d\x0a" + data[4:], "pcapng"),
        (b"bad!" + data[4:], "magic"),
        (data[:4] + b"\x03\x00" + data[6:], "version"),
        (data[:20] + b"\x65\x00\x00\x00" + data[24:], "Ethernet"),
        (data[:32] + b"\xff\xff\xff\xff" + data[36:], "exceeds"),
    ]
    for content, error in cases:
        path.write_bytes(content)
        result = run(path, status=2)
        assert error in result.stderr and result.stdout == ""
    path.write_bytes(data[:24])
    assert run(path).stdout == "\n"
    assert run("-s", path).stdout == ""

print("CLI and all five capture checks passed")
