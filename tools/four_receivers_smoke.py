#!/usr/bin/env python3
"""Run four independent loopback SpiderBFT *research receiver processes*.

The binary is compiled separately by Cargo. Uses its existing demo-only CLI,
known PUBLIC test keys and the existing signed-vote wire protocol. Four
receivers must each observe an authenticated 3-of-4 prevote certificate.

No automatic leader voting, block commit, finality or real money. The smoke
checks *process separation + wire transfer + quorum collection*, not consensus.

Usage: python3 tools/four_receivers_smoke.py /path/to/spider-node
"""
from __future__ import annotations

import pathlib
import socket
import subprocess
import sys
import tempfile
import time


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def checked_send(binary: str, port: int, validator: int, guard: pathlib.Path, *, expected_new: bool = True) -> None:
    cmd = [binary, "bft-send-vote", str(port), str(validator), str(guard)]
    # A receiver needs a moment to bind, particularly on shared CI runners.
    # The signing guard permits an identical retransmission; it rejects
    # conflicting hashes even after a failed connection attempt.
    for attempt in range(30):
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
        if result.returncode == 0:
            expected = f"newly recorded: {str(expected_new).lower()}"
            if expected not in result.stdout:
                raise AssertionError(f"Unexpected vote response (wanted {expected!r}): {result.stdout!r}")
            return
        if "Connection refused" not in result.stderr and "connection refused" not in result.stderr:
            raise AssertionError(f"Signed send failed (not a startup race): {result.stderr!r}")
        time.sleep(0.1)
    raise AssertionError(f"Receiver on port {port} did not become available")


def run(binary: str) -> None:
    exe = pathlib.Path(binary).resolve(strict=True)
    if not exe.is_file():
        raise ValueError("spider-node binary path is not a regular file")
    with tempfile.TemporaryDirectory(prefix="spider-four-receivers-") as tmp:
        root = pathlib.Path(tmp)
        listeners: list[subprocess.Popen[str]] = []
        try:
            # Four separate operating-system processes, not threads or a
            # shared BftInbox in one process.
            ports: list[int] = []
            while len(ports) < 4:
                candidate = free_loopback_port()
                if candidate not in ports:
                    ports.append(candidate)
            for port in ports:
                listeners.append(
                    subprocess.Popen(
                        [str(exe), "bft-receive", str(port), "3"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                )
            for port in ports:
                for validator in (1, 2, 3):
                    checked_send(str(exe), port, validator, root / f"signer-{validator}")
            # Two distinct validators: no quorum, even when both messages are valid.
            insufficient_port = free_loopback_port()
            insufficient = subprocess.Popen(
                [str(exe), "bft-receive", str(insufficient_port), "2"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            listeners.append(insufficient)
            for validator in (1, 2):
                checked_send(str(exe), insufficient_port, validator, root / f"signer-{validator}")

            # Identical retransmission must NOT count as a second validator.
            replay_port = free_loopback_port()
            replay = subprocess.Popen(
                [str(exe), "bft-receive", str(replay_port), "2"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            listeners.append(replay)
            checked_send(str(exe), replay_port, 1, root / "signer-1")
            checked_send(str(exe), replay_port, 1, root / "signer-1", expected_new=False)

            for index, receiver in enumerate(listeners):
                stdout, stderr = receiver.communicate(timeout=20)
                if receiver.returncode != 0:
                    raise AssertionError(f"Receiver {index+1} exited {receiver.returncode}: {stderr}")
                if index < 4:
                    expected = "Recorded 3 votes and 0 timeouts; 3-of-4 prevote QC: true"
                elif index == 4:
                    expected = "Recorded 2 votes and 0 timeouts; 3-of-4 prevote QC: false"
                else:
                    expected = "Recorded 1 votes and 0 timeouts; 3-of-4 prevote QC: false"
                if expected not in stdout:
                    raise AssertionError(f"Receiver {index+1}: expected {expected!r}; got {stdout!r} stderr={stderr!r}")
                print(f"receiver-{index+1}: {expected}; NO finality")
        finally:
            for receiver in listeners:
                if receiver.poll() is None:
                    receiver.kill()
                try:
                    receiver.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    receiver.kill()
                    receiver.communicate(timeout=3)
    print("PASS: four independent research receivers + two negative quorum/replay scenarios; block finality NOT tested")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: four_receivers_smoke.py /path/to/spider-node")
    run(sys.argv[1])
