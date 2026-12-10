#!/usr/bin/env python3
"""Read-only on-chain anomaly, deposit proof, RPC state, and public alert checks (stdlib + SQLite)."""

from __future__ import annotations

import argparse, contextlib, hashlib, http.client, json, re, sqlite3, ssl, sys
import urllib.error, urllib.parse, urllib.request
from pathlib import Path
from typing import Any

ERC20_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
DEFAULT_RPC_PRIMARY, DEFAULT_RPC_SECONDARY = "https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"
DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ETH_USDC, ETH_DAI = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "0x6b175474e89094c44da98b954eedeac495271d0f"
UNIV3_USDC_WETH_POOL, SENTINEL_QUIET_ADDR = "0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640", "0x000000000000000000000000000000000000dead"
MAX_HTTP_BYTES = 8 * 1024 * 1024
NET_ERRORS = (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, RuntimeError, ValueError, TypeError)
TOPIC_ADDR_RE, CVE_RE, INLINE_TX_RE = re.compile(r"^0x0{24}([0-9a-fA-F]{40})$"), re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.I), re.compile(r"\b(0x[0-9a-fA-F]{64})\b")
SCHEMA_SQL = """CREATE TABLE IF NOT EXISTS deposit_claims (claim_id TEXT PRIMARY KEY, chain TEXT NOT NULL, tx_hash TEXT NOT NULL, expected_asset TEXT NOT NULL, expected_to TEXT NOT NULL, expected_min_raw TEXT NOT NULL, min_confirmations INTEGER NOT NULL, verdict TEXT NOT NULL, reason TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_claims_tx ON deposit_claims(chain, tx_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_claimed_tx ON deposit_claims(chain, tx_hash) WHERE verdict IN ('VERIFIED', 'HOLD_UNCONFIRMED');
CREATE TABLE IF NOT EXISTS erc20_outflows (chain TEXT NOT NULL, tx_hash TEXT NOT NULL, log_index INTEGER NOT NULL, block_number INTEGER NOT NULL, asset_contract TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT NOT NULL, amount_raw TEXT NOT NULL, is_baseline INTEGER NOT NULL, PRIMARY KEY (chain, tx_hash, log_index));
CREATE TABLE IF NOT EXISTS rpc_read_audit (audit_id INTEGER PRIMARY KEY AUTOINCREMENT, probe_id TEXT NOT NULL, chain TEXT NOT NULL, endpoint TEXT NOT NULL, block_number INTEGER, reference_block INTEGER, lag_blocks INTEGER, read_state TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS security_alerts (dedup_key TEXT PRIMARY KEY, key_kind TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL, title TEXT NOT NULL, first_published TEXT NOT NULL, source_count INTEGER NOT NULL, sources_csv TEXT NOT NULL, ransomware_flag INTEGER NOT NULL, triage_decision TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alert_sources (dedup_key TEXT NOT NULL, source_name TEXT NOT NULL, PRIMARY KEY (dedup_key, source_name));"""
SQL_INS_BASE = "INSERT OR REPLACE INTO erc20_outflows VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)"
SQL_INS_CAND = "INSERT OR IGNORE INTO erc20_outflows VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)"


def norm_hex(val: Any, hex_chars: int, label: str) -> str:
    s = val.strip().lower() if isinstance(val, str) else ""
    if len(s) != hex_chars + 2 or not s.startswith("0x") or any(c not in "0123456789abcdef" for c in s[2:]): raise ValueError(f"Invalid {label}: {val!r}")
    return s


def parse_uint(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, str)): raise ValueError(f"Invalid uint: {val!r}")
    s = str(val).strip().lower() if isinstance(val, str) else ""
    out = val if isinstance(val, int) else (0 if s in ("0x", "0x0", "0") else int(s, 16 if s.startswith("0x") else 10))
    if out < 0: raise ValueError(f"Negative uint: {val!r}")
    return out


def topic_to_addr(topic: Any) -> str | None:
    m = TOPIC_ADDR_RE.fullmatch(topic.strip()) if isinstance(topic, str) else None
    return ("0x" + m.group(1).lower()) if m else None


def fetch_https_json(url: str, payload: dict[str, Any] | None = None, timeout: int = 10) -> Any:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc: raise ValueError(f"Only https:// endpoints are permitted: {url}")
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"User-Agent": "onchain-anomaly-checks/1.0", "Accept": "application/json", **({"Content-Type": "application/json"} if body else {})}
    with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers), context=ssl.create_default_context(), timeout=timeout) as resp:
        raw = resp.read(MAX_HTTP_BYTES + 1)
    if len(raw) > MAX_HTTP_BYTES: raise ValueError(f"HTTP payload exceeds {MAX_HTTP_BYTES} bytes: {url}")
    return json.loads(raw.decode("utf-8"))


def rpc_call(endpoint: str, method: str, params: list[Any], timeout: int = 10) -> Any:
    resp = fetch_https_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=timeout)
    if not isinstance(resp, dict) or ("error" not in resp and "result" not in resp): raise ValueError("Malformed JSON-RPC envelope")
    if resp.get("error") is not None: raise RuntimeError(f"JSON-RPC error: {resp['error']}")
    return resp.get("result")


def _verdict_r1(exp_raw: int, exp_asset: str, exp_to: str, min_conf: int, prior_claim: str | None, has_rcpt: bool, rcpt: dict[str, Any] | None, head_blk: int | None) -> tuple[str, str]:
    if exp_raw <= 0 or min_conf < 1: return "REJECT_INVALID_PARAMS", "expected_min_raw and min_confirmations must be >= 1"
    if prior_claim is not None: return "REJECT_REPLAY", f"tx_hash already claimed by {prior_claim}"
    if head_blk is None or not has_rcpt: return "UNREAD_RPC", "head_block or receipt unavailable from RPC"
    if rcpt is None: return "REJECT_TX_NOT_FOUND", "null receipt on node"
    if rcpt.get("blockNumber") is None: return "HOLD_UNCONFIRMED", "pending receipt without blockNumber"
    if str(rcpt.get("status", "")).lower() != "0x1": return "REJECT_REVERTED_TX", f"status={rcpt.get('status')}"
    tx_blk = parse_uint(rcpt["blockNumber"])
    confs = max(0, head_blk - tx_blk + 1)
    if confs < min_conf: return "HOLD_UNCONFIRMED", f"confirmations={confs} < {min_conf}"
    matched_raw, other_asset, other_to = 0, False, False
    for lg in rcpt.get("logs") or []:
        topics = lg.get("topics")
        if not isinstance(topics, list) or len(topics) != 3 or str(topics[0]).lower() != ERC20_TRANSFER_TOPIC: continue
        to_addr, asset_addr, amt = topic_to_addr(topics[2]), str(lg.get("address", "")).lower(), parse_uint(lg.get("data") or "0x0")
        if asset_addr == exp_asset and to_addr == exp_to: matched_raw += amt
        elif to_addr == exp_to and amt > 0: other_asset = True
        elif asset_addr == exp_asset and amt > 0: other_to = True
    if matched_raw >= exp_raw: return "VERIFIED", f"block={tx_blk} matched_raw={matched_raw}"
    if matched_raw > 0: return "REJECT_UNDERPAID", f"matched_raw={matched_raw} < {exp_raw}"
    if other_asset: return "REJECT_WRONG_ASSET", "recipient paid in unexpected asset contract"
    if other_to: return "REJECT_WRONG_RECIPIENT", "expected asset sent to different recipient"
    return "REJECT_NO_TRANSFER", "no matching ERC-20 Transfer log"


def eval_r1_deposit_proofs(conn: sqlite3.Connection, claims: list[dict[str, Any]], receipts: dict[str, dict[str, Any] | None], head_blk: int | None) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for c in claims:
        cid, chain, tx_h = str(c["claim_id"]).strip(), str(c["chain"]).strip().lower(), norm_hex(c["tx_hash"], 64, "tx_hash")
        if not cid:
            results.append({"claim_id": "", "tx_hash": tx_h, "verdict": "REJECT_INVALID_PARAMS", "reason": "claim_id must not be empty"})
            continue
        exp_asset, exp_to, exp_raw, min_conf = norm_hex(c["expected_asset"], 40, "asset"), norm_hex(c["expected_to"], 40, "recipient"), parse_uint(c["expected_min_raw"]), int(c.get("min_confirmations", 1))
        existing = conn.execute("SELECT chain, tx_hash, expected_asset, expected_to, expected_min_raw, min_confirmations, verdict, reason FROM deposit_claims WHERE claim_id=?", (cid,)).fetchone()
        if existing:
            if existing[:6] != (chain, tx_h, exp_asset, exp_to, str(exp_raw), min_conf):
                results.append({"claim_id": cid, "tx_hash": tx_h, "verdict": "REJECT_CLAIM_CONFLICT", "reason": "claim_id reused with altered fields"})
                continue
            if existing[6] not in ("UNREAD_RPC", "HOLD_UNCONFIRMED"):
                results.append({"claim_id": cid, "tx_hash": tx_h, "verdict": existing[6], "reason": existing[7]})
                continue
        prior = conn.execute("SELECT claim_id FROM deposit_claims WHERE chain=? AND tx_hash=? AND claim_id!=? AND verdict IN ('VERIFIED', 'HOLD_UNCONFIRMED') LIMIT 1", (chain, tx_h, cid)).fetchone()
        verdict, reason = _verdict_r1(exp_raw, exp_asset, exp_to, min_conf, prior[0] if prior is not None else None, tx_h in receipts, receipts.get(tx_h), head_blk)
        conn.execute("INSERT OR REPLACE INTO deposit_claims VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (cid, chain, tx_h, exp_asset, exp_to, str(exp_raw), min_conf, verdict, reason))
        results.append({"claim_id": cid, "tx_hash": tx_h, "verdict": verdict, "reason": reason})
    conn.commit()
    return results


def eval_r2_outflow_spikes(conn: sqlite3.Connection, cfg: dict[str, Any]) -> dict[str, Any]:
    if cfg.get("unread_error"):
        return {"status": "UNREAD_RPC", "error": str(cfg["unread_error"]), "baseline_samples": 0, "findings": []}
    chain, asset, sender = str(cfg["chain"]).lower(), norm_hex(cfg["asset_contract"], 40, "asset"), norm_hex(cfg["sender"], 40, "sender")
    min_floor, mult = parse_uint(cfg.get("min_floor_raw", "1")), max(1, int(cfg.get("spike_multiplier", 5)))
    new_cp_min = parse_uint(cfg.get("new_counterparty_min_raw", str(min_floor)))
    for r in cfg.get("baseline", []):
        conn.execute(SQL_INS_BASE, (chain, norm_hex(r["tx_hash"], 64, "tx_hash"), int(r["log_index"]), int(r["block_number"]), asset, sender, norm_hex(r["recipient"], 40, "recipient"), str(parse_uint(r["amount_raw"]))))
    cand_keys: list[tuple[str, int]] = []
    for r in cfg.get("candidates", []):
        tx_h, lidx = norm_hex(r["tx_hash"], 64, "tx_hash"), int(r["log_index"])
        conn.execute(SQL_INS_CAND, (chain, tx_h, lidx, int(r["block_number"]), asset, sender, norm_hex(r["recipient"], 40, "recipient"), str(parse_uint(r["amount_raw"]))))
        cand_keys.append((tx_h, lidx))
    conn.commit()
    base_rows = conn.execute("SELECT amount_raw, recipient FROM erc20_outflows WHERE chain=? AND asset_contract=? AND sender=? AND is_baseline=1", (chain, asset, sender)).fetchall()
    vals, known_rcpts = sorted(int(r[0]) for r in base_rows if int(r[0]) > 0), {r[1] for r in base_rows}
    if not vals and not known_rcpts:
        return {"status": "INSUFFICIENT_BASELINE", "baseline_samples": 0, "findings": []}
    median_raw = (vals[len(vals) // 2] if len(vals) % 2 else (vals[len(vals) // 2 - 1] + vals[len(vals) // 2]) // 2) if vals else None
    findings: list[dict[str, Any]] = []
    for tx_h, lidx in cand_keys:
        row = conn.execute("SELECT block_number, recipient, amount_raw FROM erc20_outflows WHERE chain=? AND tx_hash=? AND log_index=? AND is_baseline=0", (chain, tx_h, lidx)).fetchone()
        if not row or int(row[2]) < min_floor: continue
        blk, rcpt, amt = row[0], row[1], int(row[2])
        is_spike = median_raw is not None and (median_raw == 0 or amt >= mult * median_raw)
        verdict = "ALERT_OUTFLOW_SPIKE" if is_spike else ("ALERT_NEW_COUNTERPARTY" if (known_rcpts and rcpt not in known_rcpts and amt >= new_cp_min) else "NORMAL_FLOW")
        findings.append({"tx_hash": tx_h, "block": blk, "recipient": rcpt, "amount_raw": str(amt), "ratio_vs_median": (round(amt / median_raw, 2) if median_raw else None), "verdict": verdict})
    return {"status": "EVALUATED", "baseline_samples": len(vals), "median_raw": (str(median_raw) if median_raw is not None else "n/a"), "findings": findings}


def _valid_obs(val: Any) -> bool: return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def eval_r3_rpc_state(conn: sqlite3.Connection, probes: list[dict[str, Any]], max_lag: int = 3) -> list[dict[str, Any]]:
    valid_blocks = [int(p["block_number"]) for p in probes if p.get("ok") and p.get("block_number") is not None and _valid_obs(p.get("observed_transfers"))]
    ref_blk, out = (max(valid_blocks) if valid_blocks else None), []
    for p in probes:
        pid, chain, ep, obs = str(p["probe_id"]), str(p["chain"]).lower(), str(p["endpoint"]), p.get("observed_transfers")
        if not p.get("ok") or p.get("block_number") is None or not _valid_obs(obs):
            blk, lag, state, detail = None, None, "UNREAD_ERROR", str(p.get("error") or "missing block_number or observed_transfers")
        else:
            blk = int(p["block_number"])
            lag = (ref_blk - blk) if ref_blk is not None else 0
            state = "STALE_RPC" if lag > max_lag else ("NO_MOVEMENT_VERIFIED" if obs == 0 else "VERIFIED_ACTIVE")
            detail = f"lag={lag} blocks > max_lag={max_lag}" if lag > max_lag else f"synced block={blk} (lag={lag}), transfers={obs}"
        conn.execute("INSERT INTO rpc_read_audit (probe_id, chain, endpoint, block_number, reference_block, lag_blocks, read_state, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (pid, chain, ep, blk, ref_blk, lag, state, detail))
        out.append({"probe_id": pid, "block": blk, "lag": lag, "read_state": state, "detail": detail})
    conn.commit()
    return out


def eval_r4_alert_triage(conn: sqlite3.Connection, items: list[dict[str, Any]], keywords: list[str], unread_error: str | None = None) -> dict[str, Any]:
    kw_low = [k.lower().strip() for k in keywords if k.strip()]
    for it in items:
        src, vendor, product = str(it.get("source", "unknown")).strip().lower(), str(it.get("vendor", "")).strip(), str(it.get("product", "")).strip()
        title, dt, ransom = str(it.get("title", "")).strip(), str(it.get("date", "")).strip(), (1 if it.get("ransomware") else 0)
        cve, txh = CVE_RE.search(title), INLINE_TX_RE.search(title)
        dkey, kkind = (cve.group(1).upper(), "cve") if cve else ((txh.group(1).lower(), "tx_hash") if txh else ("fp:" + hashlib.sha256(f"{vendor.lower()}|{product.lower()}|{dt}".encode("utf-8")).hexdigest()[:16], "fingerprint"))
        conn.execute("INSERT OR IGNORE INTO alert_sources VALUES (?, ?)", (dkey, src))
        srcs = [r[0] for r in conn.execute("SELECT source_name FROM alert_sources WHERE dedup_key=? ORDER BY source_name", (dkey,))]
        prev = conn.execute("SELECT vendor, product, title, first_published, ransomware_flag, triage_decision FROM security_alerts WHERE dedup_key=?", (dkey,)).fetchone()
        dates = [d for d in (dt, prev[3] if prev else "") if d]
        first_dt, merged_ransom = (min(dates) if dates else ""), (max(ransom, int(prev[4])) if prev else ransom)
        hay = f"{vendor} {product} {title} {prev[0] if prev else ''} {prev[1] if prev else ''} {prev[2] if prev else ''}".lower()
        in_scope = any(k in hay for k in kw_low) or (prev is not None and prev[5] != "ARCHIVED_OUT_OF_SCOPE")
        decision = ("ACTION_PRIORITY" if (merged_ransom == 1 or kkind == "tx_hash" or len(srcs) >= 2) else "ACTION_REVIEW") if in_scope else "ARCHIVED_OUT_OF_SCOPE"
        conn.execute("INSERT OR REPLACE INTO security_alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (dkey, kkind, (prev[0] if prev and prev[0] else vendor), (prev[1] if prev and prev[1] else product), (prev[2] if prev and prev[2] else title), first_dt, len(srcs), ",".join(srcs), merged_ransom, decision))
    conn.commit()
    counts = dict(conn.execute("SELECT triage_decision, COUNT(*) FROM security_alerts GROUP BY triage_decision").fetchall())
    top = [{"dedup_key": r[0], "kind": r[1], "sources": r[2], "date": r[3], "title": r[4][:80]} for r in conn.execute("SELECT dedup_key, key_kind, sources_csv, first_published, title FROM security_alerts WHERE triage_decision='ACTION_PRIORITY' ORDER BY first_published DESC, dedup_key LIMIT 5")]
    status = "UNREAD_FEED" if unread_error else "EVALUATED"
    return {"status": status, **({"error": unread_error} if unread_error else {}), "ingested_rows": len(items), "unique_alerts": sum(counts.values()), "counts": counts, "top_priority": top}


def build_live_dataset(rpc_primary: str, rpc_secondary: str, kev_url: str) -> dict[str, Any]:
    probes: list[dict[str, Any]] = []
    quiet_topic = "0x" + SENTINEL_QUIET_ADDR[2:].rjust(64, "0")
    for pid, ep in (("eth-publicnode", rpc_primary), ("eth-drpc", rpc_secondary)):
        try:
            blk = parse_uint(rpc_call(ep, "eth_blockNumber", []))
            q_logs = rpc_call(ep, "eth_getLogs", [{"fromBlock": hex(blk), "toBlock": hex(blk), "address": ETH_USDC, "topics": [ERC20_TRANSFER_TOPIC, quiet_topic]}])
            if not isinstance(q_logs, list): raise ValueError("eth_getLogs did not return a list")
            probes.append({"probe_id": pid, "chain": "ethereum", "endpoint": ep, "ok": True, "block_number": blk, "observed_transfers": len(q_logs)})
        except NET_ERRORS as exc:
            probes.append({"probe_id": pid, "chain": "ethereum", "endpoint": ep, "ok": False, "error": str(exc)})
    healthy = [p for p in probes if p.get("ok") and p.get("block_number") is not None]
    best = max(healthy, key=lambda p: int(p["block_number"])) if healthy else None
    active_rpc, head_blk = (str(best["endpoint"]), int(best["block_number"])) if best else (None, None)
    claims = [
        {"claim_id": "LIVE-CLM-1", "chain": "ethereum", "tx_hash": "0xd941dc779d2a58a5488cab266ef5cd538652b36d150e7368d3b5dd1d6b941b7d", "expected_asset": ETH_USDC, "expected_to": UNIV3_USDC_WETH_POOL, "expected_min_raw": "14950000000", "min_confirmations": 6},
        {"claim_id": "LIVE-CLM-2", "chain": "ethereum", "tx_hash": "0xD941DC779D2A58A5488CAB266EF5CD538652B36D150E7368D3B5DD1D6B941B7D", "expected_asset": ETH_USDC, "expected_to": UNIV3_USDC_WETH_POOL, "expected_min_raw": "14950000000", "min_confirmations": 6},
        {"claim_id": "LIVE-CLM-3", "chain": "ethereum", "tx_hash": "0x2bef3952ce17f9dffdfd3c6df1cfdbc355796a8cff600afc52f7371ba7597b73", "expected_asset": ETH_DAI, "expected_to": "0x5a209e1dda43cd42a0867b14c740b14fe4c1068b", "expected_min_raw": "1000000", "min_confirmations": 6},
    ]
    receipts, base_rows, cand_rows, r2_err = {}, [], [], (None if active_rpc else "no healthy RPC endpoint")
    if active_rpc and head_blk is not None:
        for txh in {norm_hex(c["tx_hash"], 64, "tx_hash") for c in claims}:
            try: receipts[txh] = rpc_call(active_rpc, "eth_getTransactionReceipt", [txh])
            except NET_ERRORS: continue
        try:
            logs = rpc_call(active_rpc, "eth_getLogs", [{"fromBlock": hex(max(0, head_blk - 60)), "toBlock": hex(head_blk), "address": ETH_USDC, "topics": [ERC20_TRANSFER_TOPIC, "0x" + UNIV3_USDC_WETH_POOL[2:].rjust(64, "0")]}])
            if not isinstance(logs, list): raise ValueError("eth_getLogs did not return a list")
            for lg in logs:
                rcpt = topic_to_addr(lg.get("topics", [None, None, None])[2]) if len(lg.get("topics", [])) == 3 else None
                if rcpt:
                    blk_n = parse_uint(lg["blockNumber"])
                    (base_rows if blk_n <= head_blk - 15 else cand_rows).append({"tx_hash": lg["transactionHash"], "log_index": parse_uint(lg["logIndex"]), "block_number": blk_n, "recipient": rcpt, "amount_raw": str(parse_uint(lg.get("data") or "0x0"))})
        except NET_ERRORS as exc:
            r2_err = str(exc)
    alerts, kev_err = [], None
    try:
        kev_doc = fetch_https_json(kev_url, timeout=15)
        vulns = kev_doc.get("vulnerabilities") if isinstance(kev_doc, dict) else None
        if not isinstance(vulns, list): raise ValueError("Malformed CISA KEV vulnerabilities list")
        alerts = [{"source": "cisa-kev", "vendor": v.get("vendorProject", ""), "product": v.get("product", ""), "title": f"{v.get('cveID', '')} {v.get('vulnerabilityName', '')}".strip(), "date": v.get("dateAdded", ""), "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"} for v in vulns]
    except NET_ERRORS as exc:
        kev_err = str(exc)
    return {
        "head_block": head_blk, "receipts": receipts, "claims": claims, "rpc_probes": probes,
        "outflows": {"chain": "ethereum", "asset_contract": ETH_USDC, "sender": UNIV3_USDC_WETH_POOL, "min_floor_raw": "100000000", "spike_multiplier": 5, "new_counterparty_min_raw": "25000000000", "baseline": base_rows, "candidates": cand_rows, **({"unread_error": r2_err} if r2_err else {})},
        "alerts": {"watchlist_keywords": ["linux", "openssh", "openssl", "nginx", "chromium", "docker"], "items": alerts, **({"unread_error": kev_err} if kev_err else {})},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Deterministic on-chain anomaly & public alert checks (stdlib + SQLite)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="Run against local JSON fixture (default)")
    mode.add_argument("--live", action="store_true", help="Run read-only checks against public Ethereum RPCs and CISA KEV")
    ap.add_argument("--fixture", default=str(Path(__file__).resolve().parent / "fixtures" / "sample_inputs.json"))
    ap.add_argument("--db", default=":memory:", help="SQLite database path (default: :memory:)")
    ap.add_argument("--rpc-primary", default=DEFAULT_RPC_PRIMARY)
    ap.add_argument("--rpc-secondary", default=DEFAULT_RPC_SECONDARY)
    ap.add_argument("--kev-url", default=DEFAULT_KEV_URL)
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    args = ap.parse_args()
    try:
        if args.live:
            data = build_live_dataset(args.rpc_primary, args.rpc_secondary, args.kev_url)
        else:
            data = json.loads(Path(args.fixture).read_text(encoding="utf-8"))
            if not isinstance(data, dict): raise ValueError("Fixture root must be a JSON object")
            data["receipts"] = {norm_hex(k, 64, "tx_hash"): v for k, v in data.get("receipts", {}).items()}
        with contextlib.closing(sqlite3.connect(args.db)) as conn:
            conn.executescript(SCHEMA_SQL)
            al = data["alerts"]
            report = {"mode": "live" if args.live else "offline", "r1_deposit_proofs": eval_r1_deposit_proofs(conn, data["claims"], data["receipts"], data.get("head_block")), "r2_outflow_spikes": eval_r2_outflow_spikes(conn, data["outflows"]), "r3_rpc_read_state": eval_r3_rpc_state(conn, data["rpc_probes"]), "r4_alert_triage": eval_r4_alert_triage(conn, al["items"], al["watchlist_keywords"], al.get("unread_error"))}
    except (*NET_ERRORS, KeyError, sqlite3.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.json: print(json.dumps(report, indent=2)); return 0
    print(f"=== Mode: {report['mode'].upper()} ===\n[R1] Deposit proof integrity:")
    for r in report["r1_deposit_proofs"]: print(f"  {r['claim_id'] or '<empty>'}: {r['verdict']} ({r['reason']})")
    r2, r4 = report["r2_outflow_spikes"], report["r4_alert_triage"]
    print(f"[R2] Outflow spike vs SQLite baseline: status={r2['status']} samples={r2['baseline_samples']} median_raw={r2.get('median_raw', 'n/a')}")
    for f in r2["findings"]: print(f"  block={f['block']} tx={f['tx_hash'][:14]}.. raw={f['amount_raw']} ratio={f['ratio_vs_median']}x -> {f['verdict']}")
    print("[R3] RPC read-state guard:")
    for p in report["r3_rpc_read_state"]: print(f"  {p['probe_id']}: {p['read_state']} ({p['detail']})")
    print(f"[R4] Public alert dedup & triage: status={r4['status']} ingested={r4['ingested_rows']} unique={r4['unique_alerts']} counts={r4['counts']}")
    for a in r4["top_priority"]: print(f"  PRIORITY {a['dedup_key']} [{a['kind']}] sources={a['sources']} ({a['date']}): {a['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
