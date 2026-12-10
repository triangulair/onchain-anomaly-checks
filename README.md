# onchain-anomaly-checks

Read-only Python 3.10+ and SQLite rules for deposit proof verification, ERC-20 outflow anomaly checks, RPC read-state auditing, and deduplicated public alert triage. Built with the Python standard library only (`sqlite3`, `urllib.request`, `ssl`, `json`, `hashlib`).

Maintained as part of the independent technical showcase at [**tokenoverflow.xyz**](https://tokenoverflow.xyz).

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
| **`R1`** | `deposit_proof_integrity` | Enforces `(chain, lower(tx_hash))` uniqueness across claim IDs in SQLite, requires receipt `status == 0x1` and `min_confirmations`, and sums 3-topic ERC-20 `Transfer` logs (excluding 4-topic ERC-721 events) matching the exact token contract and 32-byte padded recipient address. | Verifies vault receipt without binding `tx.from` ownership to a user identity; deposits routed through aggregator hops or native ETH internal calls do not emit a direct ERC-20 `Transfer` to the vault without trace decoding. |
| **`R2`** | `outflow_spike_vs_baseline` | Computes the exact integer median of historical positive outflows per `(chain, asset_contract, sender)` from SQLite and flags candidate transfers above `min_floor_raw` that reach `spike_multiplier * median` or pay an unseen recipient above `new_counterparty_min_raw`. | Unlabeled hot-to-cold wallet rebalancing and scheduled contract migrations trigger alerts without an explicit allowlist; free public RPC nodes restrict `eth_getLogs` block ranges. |
| **`R3`** | `rpc_read_state_guard` | Audits each JSON-RPC probe into four explicit SQLite states (`NO_MOVEMENT_VERIFIED`, `VERIFIED_ACTIVE`, `STALE_RPC` when block lag exceeds `max_lag` against the highest peer block, and `UNREAD_ERROR` on HTTP or JSON-RPC failure). | Two public RPC endpoints backed by the same upstream provider can share identical block lag; transient single-cycle timeouts log `UNREAD_ERROR` by design rather than alerting as fund movement. |
| **`R4`** | `public_alert_dedup_triage` | Extracts a canonical deduplication key (`CVE-YYYY-NNNN+`, `0x` 64-hex transaction hash, or 16-char SHA-256 `(vendor, product, date)` fingerprint), deduplicates distinct feeds idempotently in SQLite, and promotes in-scope items with multi-source confirmation, ransomware flags, or on-chain tx hashes to `ACTION_PRIORITY`. | Early on-chain exploit reports published before CVE assignment without a shared transaction hash remain separate rows until an analyst links a common identifier. |

## Reproducible usage

Requires Python 3.10+ with zero third-party packages and no API keys. Offline mode runs against the synthetic fixture [**fixtures/sample_inputs.json**](fixtures/sample_inputs.json) with zero network traffic; live mode queries public Ethereum JSON-RPC endpoints (`https://ethereum-rpc.publicnode.com`, `https://eth.drpc.org`) and the public CISA Known Exploited Vulnerabilities JSON feed:

```bash
python3 onchain_checks.py --offline
python3 onchain_checks.py --live
python3 onchain_checks.py --offline --json
python3 onchain_checks.py --live --db /tmp/onchain_checks.sqlite
sqlite3 /tmp/onchain_checks.sqlite "SELECT claim_id, verdict, reason FROM deposit_claims;"
```

## Scope and authorship note

Read-only verification utility using public ledger records and public vulnerability feeds only; no private keys, signing logic, or personal wallet addresses are included. Script structure and SQLite schema were drafted with AI coding assistance (Claude and Gemini), with detection rules, EVM ABI log checks, and live public RPC verification specified and reviewed manually.

## License

Released under the MIT License. See [**LICENSE**](LICENSE).
