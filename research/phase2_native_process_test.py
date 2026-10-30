#!/usr/bin/env python3
"""Run native Rust Phase-2 research peers as separate processes.

Checks independent process transport and certified replay of ONE fixed
research height, not multi-round safety or production network finality.
Usage: python3 research/phase2_native_process_test.py target/debug/spider-bft-phase2-peer
"""
from __future__ import annotations

import argparse
import concurrent.futures
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def select_base_port() -> int:
    # Select a free contiguous group of four localhost ports (TOCTOU for tests only).
    for _ in range(100):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            base = sock.getsockname()[1]
        if base > 65000 or base < 1024:
            continue
        sockets = []
        try:
            for port in range(base, base + 4):
                s = socket.socket()
                s.bind(("127.0.0.1", port))
                sockets.append(s)
            return base
        except OSError:
            pass
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError("No four contiguous free loopback ports")


def exercise(binary: Path, participants: tuple[int, ...], expected_success: bool) -> None:
    base = select_base_port()
    with tempfile.TemporaryDirectory(prefix="spider-phase2-native-") as temp:
        procs = [
            subprocess.Popen(
                [str(binary), str(index), str(base), temp],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for index in participants
        ]
        try:
            fingerprints = set()
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(procs)) as pool:
                futures = [pool.submit(p.communicate, timeout=20) for p in procs]
                results = [future.result() for future in futures]
            for index, proc, (out, err) in zip(participants, procs, results):
                success = proc.returncode == 0 and "CERTIFIED_LEDGER_COMMIT" in out
                proof = Path(temp) / f"validator-{index}" / "certified" / "00000000000000000001.json"
                if expected_success and success and not proof.is_file():
                    raise AssertionError(f"validator {index} reported commit without durable evidence file")
                if expected_success and success:
                    evidence = __import__("json").loads(proof.read_text(encoding="utf-8"))
                    block = evidence["proposal"]["block"]
                    fingerprints.add((block["hash"], block["state_root"], block["height"]))
                if not expected_success and proof.exists():
                    raise AssertionError(f"validator {index} wrote an unjustified certified block")
                if success != expected_success:
                    raise AssertionError(
                        f"validator {index}: success={success}, expected={expected_success}, "
                        f"rc={proc.returncode}\nstdout={out[-1600:]}\nstderr={err[-1600:]}"
                    )
            if expected_success and len(fingerprints) != 1:
                raise AssertionError(f"validator evidence disagreed: {fingerprints}")
        finally:
            for proc in procs:
                if proc.poll() is None:
                    proc.kill()
            for proc in procs:
                proc.wait(timeout=3)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path, help="built native Rust research executable")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if not binary.is_file():
        raise SystemExit("missing native Rust research executable")
    start = time.monotonic()
    exercise(binary, (0, 1, 2, 3), True)
    exercise(binary, (0, 1), False)
    print(f"PASS: 4 Rust processes independently commit one evidenced block; 2/4 cannot, {time.monotonic()-start:.1f}s")
    print("SCOPE: one localhost research height with public keys; not production consensus")


if __name__ == "__main__":
    main()
