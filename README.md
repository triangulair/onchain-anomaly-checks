# onchain-anomaly-checks

Deterministic Python 3.10+ and SQLite rules for deposit proof verification, ERC-20 outflow anomaly checks, public JSON-RPC read-state auditing, and deduplicated public alert triage. Built with the Python standard library only (`sqlite3`, `urllib.request`, `ssl`, `json`, `hashlib`).

Project page: [**tokenoverflow.xyz**](https://tokenoverflow.xyz).

## Operational problem

Small risk, treasury, and security teams routinely hit four failure modes when running lightweight monitoring scripts:

1. **Invalid or replayed deposit proofs**: a submitted `tx_hash` exists on-chain, yet it reverted, paid the wrong ERC-20 token contract, underpaid the expected vault, or was already claimed under another ticket.
2. **Noisy outflow alerts**: fixed thresholds either miss sudden treasury drains or fire constantly on routine liquidity movements, while 64-bit signed SQLite `INTEGER` columns fail above `9.22e18` raw units on 18-decimal tokens (or lose wei precision if coerced to `REAL`).
3. **Silent RPC blind spots**: a rate-limited, timed-out, or lagging public JSON-RPC node gets logged as "zero transfers" instead of an unread state, masking active incidents during node outages.
4. **Duplicate public advisories**: the same vulnerability or on-chain exploit hash arrives across multiple public feeds under different titles, burying actionable items.

## Deterministic rules

All four checks persist into a single SQLite schema (`:memory:` by default, or `--db` outside the working tree). Raw `uint256` token amounts are stored as exact decimal strings and compared as arbitrary-precision Python integers to avoid SQLite `INT64` overflow.

| ID | Rule | Deterministic check | Known limits and false positives |
| :--- | :--- | :--- | :--- |
| **`R1`** | `deposit_proof_integrity` | Restricts claims to supported chains (`ethereum`), isolates per-claim parameter parsing without persisting invalid claims, enforces `(chain, lower(tx_hash))` uniqueness in SQLite, verifies `status == 0x1` and 3-topic ERC-20 `Transfer` logs (excluding 4-topic ERC-721 events) before confirmation holds, treats pending/malformed receipts as `UNREAD_RPC`, and enforces `min_confirmations` plus PoS `finalized` block when available in live mode. | Verifies vault receipt without binding `tx.from` ownership to a user identity; deposits routed through aggregator hops or native ETH internal calls do not emit a direct ERC-20 `Transfer` to the vault without trace decoding. |
| **`R2`** | `outflow_spike_vs_baseline` | Stores raw `uint256` amounts as exact decimal strings in SQLite with `INSERT OR IGNORE` so prior candidates never overwrite baseline rows, requires `min_baseline_samples` (default `3`, else `INSUFFICIENT_BASELINE`), computes the exact integer median in Python (`int`) per `(chain, asset_contract, sender)`, and flags candidates above `min_floor_raw` that reach `spike_multiplier * median` or pay an unseen recipient above `new_counterparty_min_raw`. | Unlabeled hot-to-cold wallet rebalancing and scheduled contract migrations trigger alerts without an explicit allowlist; free public RPC nodes restrict `eth_getLogs` block ranges; repeated `--live --db` runs keep prior candidates at `is_baseline=0` until promoted so unreviewed transfers cannot poison the baseline. |
| **`R3`** | `rpc_read_state_guard` | Audits each JSON-RPC probe per chain into five explicit SQLite states (`NO_MOVEMENT_VERIFIED`, `VERIFIED_ACTIVE`, `STALE_RPC` when lag exceeds `max_lag` against the chain reference block, `UNVERIFIED_SINGLE_PEER` when fewer than two distinct fresh endpoints with `lag <= max_lag` exist on a chain, and `UNREAD_ERROR` on HTTP or JSON-RPC failure) while redacting persisted endpoints and error URLs to `scheme://hostname[:port]`. | Two public RPC endpoints backed by the same upstream provider can share identical block lag; transient single-cycle timeouts log `UNREAD_ERROR` by design rather than alerting as fund movement. |
| **`R4`** | `public_alert_dedup_triage` | Extracts a canonical deduplication key (`CVE-YYYY-NNNN+`, `0x` 64-hex transaction hash, or 16-char SHA-256 `(vendor, product, date)` fingerprint), deduplicates distinct feeds idempotently in SQLite, and promotes in-scope items with multi-source confirmation, ransomware flags, or on-chain tx hashes to `ACTION_PRIORITY`. | Early on-chain exploit reports published before CVE assignment without a shared transaction hash remain separate rows until an analyst links a common identifier. |

## Exit codes

The CLI returns deterministic exit codes (both in text mode and `--json`) with precedence `1 > 3 > 2 > 0`:

| Code | Meaning | Triggered by |
| :--- | :--- | :--- |
| **`0`** | Clean | All checks verified with zero alerts, rejections, holds, or blind spots. |
| **`1`** | Fatal error | Invalid CLI flags, unreadable or malformed fixture, or SQLite failure. |
| **`2`** | Deterministic finding | Any `REJECT_*`, `HOLD_*`, `ALERT_*`, or `ACTION_PRIORITY` finding with full source visibility. |
| **`3`** | Blind spot or degraded read | Any `UNREAD_RPC` (R1/R2), `UNREAD_ERROR` (R3), `UNREAD_FEED` (R4), `STALE_RPC`, `UNVERIFIED_SINGLE_PEER`, or `INSUFFICIENT_BASELINE` state. |

Running `--offline` on [**fixtures/sample_inputs.json**](fixtures/sample_inputs.json) exits `3` because the synthetic fixture intentionally includes `UNVERIFIED_SINGLE_PEER`, `STALE_RPC`, and `UNREAD_ERROR` probes alongside R1/R2/R4 alerts. Running `--live` with healthy endpoints exits `2` on the built-in demo claims because `LIVE-CLM-2` intentionally replays `LIVE-CLM-1` and `LIVE-CLM-3` tests `REJECT_WRONG_ASSET`.

## Reproducible usage

Requires Python 3.10+ with zero third-party packages and no API keys. Offline mode runs against the synthetic fixture [**fixtures/sample_inputs.json**](fixtures/sample_inputs.json) with zero network traffic; live mode queries public Ethereum JSON-RPC endpoints (`https://ethereum-rpc.publicnode.com`, `https://eth.drpc.org`) and the public CISA Known Exploited Vulnerabilities JSON feed:

```bash
python3 onchain_checks.py --offline
python3 onchain_checks.py --live
python3 onchain_checks.py --offline --json
python3 onchain_checks.py --live --db /tmp/onchain_checks.sqlite
sqlite3 /tmp/onchain_checks.sqlite "SELECT claim_id, verdict, reason FROM deposit_claims;"
```

Example output (`python3 onchain_checks.py --offline`):

```text
=== Mode: OFFLINE ===
[R1] Deposit proof integrity:
  CLM-101: VERIFIED (block=26599600 matched_raw=2500000000)
  CLM-102: REJECT_REPLAY (tx_hash already claimed by CLM-101)
  CLM-103: REJECT_WRONG_ASSET (recipient paid in unexpected asset contract)
  CLM-104: REJECT_REVERTED_TX (status=0x0)
[R2] Outflow spike vs SQLite baseline: status=EVALUATED samples=3 median_raw=1500000000
  block=26599985 tx=0xbbbbbbbb..0004 raw=1400000000 ratio=0.93x -> NORMAL_FLOW
  block=26599988 tx=0xbbbbbbbb..0005 raw=6000000000 ratio=4.0x -> ALERT_NEW_COUNTERPARTY
  block=26599990 tx=0xbbbbbbbb..0006 raw=12500000000 ratio=8.33x -> ALERT_OUTFLOW_SPIKE
[R3] RPC read-state guard:
  eth-primary: UNVERIFIED_SINGLE_PEER (block=26600000 (single fresh peer, lag unverified), transfers=0)
  eth-lagging: STALE_RPC (lag=30 blocks > max_lag=3)
  eth-timeout: UNREAD_ERROR (HTTP 429 Too Many Requests)
[R4] Public alert dedup & triage: status=EVALUATED ingested=5 unique=3 counts={'ACTION_PRIORITY': 2, 'ARCHIVED_OUT_OF_SCOPE': 1}
  PRIORITY 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0009 [tx_hash] sources=community-mirror,public-chain-feed (2026-11-15): Unscheduled drain observed in tx 0xcccccccccccccccccccccccccccccccccccccccccc...
  PRIORITY CVE-2024-1086 [cve] sources=cert-mirror,cisa-kev (2024-05-30): CVE-2024-1086 Linux Kernel Use-After-Free Vulnerability
```

## Scope

Read-only verification utility operating on public JSON-RPC endpoints and public vulnerability feeds, with no key management or transaction signing.

## License

Released under the MIT License. See [**LICENSE**](LICENSE).
