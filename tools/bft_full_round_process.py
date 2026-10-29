#!/usr/bin/env python3
"""SpiderBFT v0.5: phase-complete, separate-process **research** fixture.

Four different `spider-node` receiver processes each verify a signed proposal,
three independent signed prevotes, and three independent signed precommits.
Each precommit signer is given an externally assembled 3-of-4 prevote QC.
Journal recovery, incomplete quorum and corrupted evidence are tested too.

This is scripted coordination with PUBLIC TEST KEYS, not autonomous consensus,
network liveness, commit/finality, production key management or safe money.
Run via `cargo test` or `python3 tools/bft_full_round_process.py PATH/TO/spider-node`.
"""
from __future__ import annotations

import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass

STARTUP_RETRIES = 45
STARTUP_DELAY_SECONDS = 0.10
CLI_TIMEOUT_SECONDS = 12
PROCESS_TIMEOUT_SECONDS = 20


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class Receiver:
    port: int
    process: subprocess.Popen[str]
    journal: pathlib.Path
    expected: str


def launch(binary: pathlib.Path, journal: pathlib.Path, sessions: int, *, port: int | None = None) -> Receiver:
    if port is None:
        port = free_port()
    proc = subprocess.Popen(
        [str(binary), "bft-research-serve", str(journal), str(port), str(sessions)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return Receiver(port, proc, journal, "")


def invoke(binary: pathlib.Path, args: list[str], expected: str) -> str:
    cmd = [str(binary), *args]
    for attempt in range(STARTUP_RETRIES):
        outcome = subprocess.run(cmd, capture_output=True, text=True, timeout=CLI_TIMEOUT_SECONDS)
        if outcome.returncode == 0:
            if expected not in outcome.stdout:
                raise AssertionError(f"expected {expected!r} from {cmd!r}; got {outcome.stdout!r}")
            return outcome.stdout
        if "connection refused" not in outcome.stderr.lower():
            raise AssertionError(f"{cmd!r} failed ({outcome.returncode}): {outcome.stderr}")
        time.sleep(STARTUP_DELAY_SECONDS)
    raise AssertionError(f"TCP receiver unavailable for command {cmd!r}")


def complete(receiver: Receiver, expected: str) -> str:
    stdout, stderr = receiver.process.communicate(timeout=PROCESS_TIMEOUT_SECONDS)
    if receiver.process.returncode != 0:
        raise AssertionError(f"receiver {receiver.port} failed: {stderr!r}")
    if expected not in stdout:
        raise AssertionError(f"receiver {receiver.port} expected {expected!r}; got {stdout!r} ({stderr!r})")
    return stdout


def proposal(binary: pathlib.Path, port: int, root: pathlib.Path) -> None:
    invoke(binary, ["bft-send-proposal", str(port), str(root / "proposer-guard")],
           "Authenticated RESEARCH proposal delivered; newly recorded: true")


def prevote(binary: pathlib.Path, port: int, index: int, root: pathlib.Path) -> dict:
    out = invoke(binary, ["bft-send-vote", str(port), str(index), str(root / f"signer-{index}")],
                 "Authenticated research prevote delivered, newly recorded: true")
    evidence = [line.removeprefix("SPIDER_PREVOTE_JSON=") for line in out.splitlines()
                if line.startswith("SPIDER_PREVOTE_JSON=")]
    if len(evidence) != 1:
        raise AssertionError(f"missing or duplicated signed vote evidence: {out!r}")
    value = json.loads(evidence[0])
    if value.get("step") != "prevote" or not isinstance(value.get("signature"), str):
        raise AssertionError("wrong prevote wire format")
    return value


def precommit(binary: pathlib.Path, port: int, index: int, root: pathlib.Path, qc: pathlib.Path) -> None:
    invoke(binary, ["bft-send-precommit", str(port), str(index),
                    str(root / f"signer-{index}"), str(qc)],
           "Authenticated research precommit delivered, newly recorded: true")


def run(binary_arg: str) -> None:
    binary = pathlib.Path(binary_arg).resolve(strict=True)
    if not binary.is_file():
        raise ValueError("spider-node executable missing")
    processes: list[subprocess.Popen[str]] = []
    with tempfile.TemporaryDirectory(prefix="spider-bft-phase-process-") as tmp:
        root = pathlib.Path(tmp)
        receivers: list[Receiver] = []
        try:
            # Four separately journaled, independently verifying OS processes.
            used_ports: set[int] = set()
            for index in range(4):
                port = free_port()
                while port in used_ports:
                    port = free_port()
                used_ports.add(port)
                receiver = launch(binary, root / f"receiver-{index}.wal", 7, port=port)
                receivers.append(receiver)
                processes.append(receiver.process)
            # Authenticated proposer and prevotes; obtain QC by collecting
            # signed receipts from *separate* validator CLI invocations.
            evidence: list[dict] = []
            for receiver_index, receiver in enumerate(receivers):
                proposal(binary, receiver.port, root)
                for signer in (1, 2, 3):
                    vote = prevote(binary, receiver.port, signer, root)
                    if receiver_index == 0:
                        evidence.append(vote)
                    elif vote != evidence[signer - 1]:
                        raise AssertionError("validator generated inconsistent prevotes")
            if len({item["signer"] for item in evidence}) != 3:
                raise AssertionError("prevote signers are not independent")
            qc_path = root / "prevote-qc.json"
            qc_path.write_text(json.dumps({"votes": evidence}, sort_keys=True), encoding="utf-8")
            for receiver in receivers:
                for signer in (1, 2, 3):
                    precommit(binary, receiver.port, signer, root, qc_path)
            result = "Research phase CandidateCertified, proposal count 1, votes 6, timeouts 0."
            for receiver in receivers:
                complete(receiver, result)
            print("PASS: four independent receiving processes validate proposal + 3 prevotes + 3 precommits")
            print("PASS: actual signed prevote certificate required to authorize each precommit")

            # Re-open a completed journal. Its replayed candidate state must
            # remain closed, and must *reject* another purported proposal.
            replay = launch(binary, receivers[0].journal, 1)
            processes.append(replay.process)
            # Retry until the listener has actually bound its socket; a
            # connection-refused startup race must not be mistaken for a
            # successful rejection of an already-closed consensus round.
            rejected = False
            for _ in range(STARTUP_RETRIES):
                out = subprocess.run(
                    [str(binary), "bft-send-proposal", str(replay.port), str(root / "proposer-guard")],
                    capture_output=True, text=True, timeout=CLI_TIMEOUT_SECONDS,
                )
                if "connection refused" in out.stderr.lower():
                    time.sleep(STARTUP_DELAY_SECONDS)
                    continue
                if out.returncode == 0 or "round already closed" not in out.stderr.lower():
                    raise AssertionError(f"closed journal did not reject replay: {out.stdout!r}, {out.stderr!r}")
                rejected = True
                break
            if not rejected:
                raise AssertionError("replay listener never became available")
            complete(replay, result)
            print("PASS: durable journal reopens in closed CandidateCertified phase")

            # An invalid 2-of-4 QC cannot produce a precommit; no receiver
            # is needed because certificate verification runs before dialing.
            insufficient_qc = root / "two-votes.json"
            insufficient_qc.write_text(json.dumps({"votes": evidence[:2]}), encoding="utf-8")
            denied = subprocess.run(
                [str(binary), "bft-send-precommit", "1", "4", str(root / "signer-4"), str(insufficient_qc)],
                capture_output=True, text=True, timeout=CLI_TIMEOUT_SECONDS,
            )
            if denied.returncode == 0 or "certificate lacks" not in denied.stderr.lower():
                raise AssertionError(f"insufficient QC accepted or wrong failure: {denied.stderr!r}")
            if (root / "signer-4" / "height-00000000000000000001.json").exists():
                raise AssertionError("failed QC attempt created a signed height lock")
            print("PASS: 2-of-4 prevotes cannot authorize precommit")

            # Incomplete quorum (2 prevotes) must not permit precommits.
            partial = launch(binary, root / "partial.wal", 3)
            processes.append(partial.process)
            proposal(binary, partial.port, root)
            prevote(binary, partial.port, 1, root)
            prevote(binary, partial.port, 2, root)
            complete(partial, "Research phase CollectPrevotes, proposal count 1, votes 2, timeouts 0.")
            print("PASS: 2-of-4 receiver remains in CollectPrevotes")

            # Crash/restart boundary after prevote QC but before precommits.
            # A new process must replay the proposal and quorum from WAL.
            incomplete_path = root / "interrupted.wal"
            interrupted = launch(binary, incomplete_path, 4)
            processes.append(interrupted.process)
            proposal(binary, interrupted.port, root)
            for signer in (1, 2, 3):
                prevote(binary, interrupted.port, signer, root)
            complete(interrupted, "Research phase CollectPrecommits, proposal count 1, votes 3, timeouts 0.")
            resumed = launch(binary, incomplete_path, 3)
            processes.append(resumed.process)
            for signer in (1, 2, 3):
                precommit(binary, resumed.port, signer, root, qc_path)
            complete(resumed, result)
            print("PASS: process restart after prevote QC does not erase prior signatures")

            # A signed QC containing a duplicated participant is not valid.
            duplicate_qc = root / "duplicate-votes.json"
            duplicate_qc.write_text(json.dumps({"votes": [evidence[0], evidence[1], evidence[1]]}), encoding="utf-8")
            denied_duplicate = subprocess.run(
                [str(binary), "bft-send-precommit", "1", "4", str(root / "signer-4"), str(duplicate_qc)],
                capture_output=True, text=True, timeout=CLI_TIMEOUT_SECONDS,
            )
            if denied_duplicate.returncode == 0 or "duplicate signer" not in denied_duplicate.stderr.lower():
                raise AssertionError(f"duplicate signer QC should fail: {denied_duplicate.stderr!r}")
            print("PASS: duplicate signatures cannot inflate a precommit quorum")

            # Deliberately corrupt a signed journal entry. Startup must fail
            # closed rather than accepting an unauthenticated replay.
            corrupt = root / "corrupted.wal"
            payload = receivers[1].journal.read_bytes()
            needle = b'"signature":"'
            offset = payload.find(needle)
            if offset == -1:
                raise AssertionError("journal has no signed evidence to corrupt")
            offset += len(needle)
            payload = payload[:offset] + b"z" + payload[offset + 1:]
            corrupt.write_bytes(payload)
            corrupted = subprocess.run(
                [str(binary), "bft-research-serve", str(corrupt), str(free_port()), "1"],
                capture_output=True, text=True, timeout=CLI_TIMEOUT_SECONDS,
            )
            if corrupted.returncode == 0:
                raise AssertionError("corrupt authenticated journal was accepted")
            print("PASS: invalid signed evidence rejected on restart")
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate(timeout=3)
    print("RESULT: authenticated research phases and recovery only; NO LEDGER FINALITY")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: bft_full_round_process.py /path/to/spider-node")
    run(sys.argv[1])
