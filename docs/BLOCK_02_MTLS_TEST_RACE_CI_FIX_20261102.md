# Spider Block 2 — mTLS gateway test synchronization fix (2026-11-02)

## Failure verified in GitHub Actions

In `logs_112216062973.zip`, the candidate compiled and 16/17
`bft_reactor` integration tests passed, including the independent-process
partition/restart test and the `valid_round` restart test. The sole failure
was the nested Python gateway contract gate. In
`test_real_encrypted_peer_bridge_forwards_single_consensus_frame`, the
receiver list was empty when checked, after a fixed 3-second `join`.

The old test suppressed `OSError` from the receiver and had no explicit
completion signal. The log does not prove whether forwarding itself failed
or the receiver was merely delayed; both cases yielded the same assertion.

## Repair scope

This changes only `gateway/tests/test_mtls.py`:

- Keep the real mutual-TLS handshake, CA verification, certificate-pin
  allowlist, and exact frame equality assertion.
- Replace the fixed 3-second thread join with an explicit completion event,
  a 12-second bounded wait, and bounded socket timeouts.
- Preserve receiver-side exceptions in the failed assertion for diagnosis.
- Verify the received frame length is within the existing protocol maximum.
- Do not skip, weaken, retry, or mock the TLS security checks.

This is a **test synchronization and failure reporting** fix; it does not
claim to fix any underlying production transport defect. Actual frame loss
still fails the test with a meaningful diagnostic.

The ZIP is cumulative: it contains the preceding Block 2 patch plus this
change. No `.github` files are included. Rust compilation and full CI
are release gates and are not asserted as locally performed.
