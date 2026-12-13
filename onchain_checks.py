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
UNIV3_USDC_WETH_POOL, SUPPORTED_CHAINS = "0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640", frozenset({"ethereum"})
MAX_HTTP_BYTES, TOPIC_ADDR_RE = 8 * 1024 * 1024, re.compile(r"^0x0{24}([0-9a-fA-F]{40})$")
FETCH_ERRORS = (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError,
                json.JSONDecodeError, UnicodeDecodeError, RuntimeError, ValueError)
BLIND_SPOT_STATES = frozenset({"UNREAD_RPC", "UNREAD_ERROR", "UNREAD_FEED", "STALE_RPC", "UNVERIFIED_SINGLE_PEER", "INSUFFICIENT_BASELINE"})
REEVAL_VERDICTS = ("UNREAD_RPC", "HOLD_UNCONFIRMED", "REJECT_TX_NOT_FOUND", "REJECT_REPLAY")
CVE_RE, INLINE_TX_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.I), re.compile(r"\b(0x[0-9a-fA-F]{64})\b")
URL_RE = re.compile(r"https?://[^\s'\"<>)\]},]+", re.I)
SCHEMA_SQL = """CREATE TABLE IF NOT EXISTS deposit_claims (claim_id TEXT PRIMARY KEY, chain TEXT NOT NULL, tx_hash TEXT NOT NULL,
  expected_asset TEXT NOT NULL, expected_to TEXT NOT NULL, expected_min_raw TEXT NOT NULL, min_confirmations INTEGER NOT NULL,
  verdict TEXT NOT NULL, reason TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_claims_tx ON deposit_claims(chain, tx_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_claimed_tx ON deposit_claims(chain, tx_hash) WHERE verdict IN ('VERIFIED', 'HOLD_UNCONFIRMED');
CREATE TABLE IF NOT EXISTS erc20_outflows (chain TEXT NOT NULL, tx_hash TEXT NOT NULL, log_index INTEGER NOT NULL,
  block_number INTEGER NOT NULL, asset_contract TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT NOT NULL,
  amount_raw TEXT NOT NULL, is_baseline INTEGER NOT NULL, PRIMARY KEY (chain, tx_hash, log_index));
CREATE TABLE IF NOT EXISTS rpc_read_audit (audit_id INTEGER PRIMARY KEY AUTOINCREMENT, probe_id TEXT NOT NULL, chain TEXT NOT NULL,
 endpoint TEXT NOT NULL, block_number INTEGER, reference_block INTEGER, lag_blocks INTEGER, read_state TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS security_alerts (dedup_key TEXT PRIMARY KEY, key_kind TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL,
  title TEXT NOT NULL, first_published TEXT NOT NULL, source_count INTEGER NOT NULL, sources_csv TEXT NOT NULL,
  ransomware_flag INTEGER NOT NULL, triage_decision TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alert_sources (dedup_key TEXT NOT NULL, source_name TEXT NOT NULL, PRIMARY KEY (dedup_key, source_name));"""
SQL_INS_BASE = "INSERT OR IGNORE INTO erc20_outflows VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)"
SQL_INS_CAND = "INSERT OR IGNORE INTO erc20_outflows VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)"
SQL_INS_CLAIM = "INSERT OR REPLACE INTO deposit_claims VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"

class _CLIParser(argparse.ArgumentParser):
    def error(self, message: str) -> None: self.exit(1, f"ERROR: {message}\n")

def norm_hex(val: Any, hex_chars: int, label: str) -> str:
    s = val.strip().lower() if isinstance(val, str) else ""
    if len(s) != hex_chars + 2 or not s.startswith("0x") or any(c not in "0123456789abcdef" for c in s[2:]):
        raise ValueError(f"Invalid {label}: {val!r}")
    return s

def parse_uint(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, str)): raise ValueError(f"Invalid uint: {val!r}")
    s = val.strip().lower() if isinstance(val, str) else ""
    out = val if isinstance(val, int) else (0 if s in ("0x", "0x0", "0") else int(s, 16 if s.startswith("0x") else 10))
    if out < 0: raise ValueError(f"Negative uint: {val!r}")
    return out

def topic_to_addr(topic: Any) -> str | None:
    m = TOPIC_ADDR_RE.fullmatch(topic.strip()) if isinstance(topic, str) else None
    return ("0x" + m.group(1).lower()) if m else None

def redact_endpoint(url: str) -> str:
    p = urllib.parse.urlparse(url.strip())
    if not p.scheme or not p.hostname: return "<invalid-endpoint>"
    try: port = f":{p.port}" if p.port is not None else ""
    except ValueError: return "<invalid-endpoint>"
    return f"{p.scheme.lower()}://{f'[{p.hostname}]' if ':' in p.hostname else p.hostname.lower()}{port}"

def sanitize_error(msg: str) -> str: return URL_RE.sub(lambda m: redact_endpoint(m.group(0)), msg)

def fetch_https_json(url: str, payload: dict[str, Any] | None = None, timeout: int = 10) -> Any:
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or not p.netloc: raise ValueError(f"Only https:// endpoints are permitted: {redact_endpoint(url)}")
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"User-Agent": "onchain-anomaly-checks/1.0", "Accept": "application/json"}
    if body is not None: hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=hdrs)
    with urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=timeout) as resp: raw = resp.read(MAX_HTTP_BYTES + 1)
    if len(raw) > MAX_HTTP_BYTES: raise ValueError(f"HTTP payload exceeds {MAX_HTTP_BYTES} bytes: {redact_endpoint(url)}")
    return json.loads(raw.decode("utf-8"))

def rpc_call(endpoint: str, method: str, params: list[Any], timeout: int = 10) -> Any:
    resp = fetch_https_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=timeout)
    if not isinstance(resp, dict) or ("error" not in resp and "result" not in resp): raise ValueError("Malformed JSON-RPC envelope")
    if resp.get("error") is not None: raise RuntimeError(f"JSON-RPC error: {resp['error']}")
    return resp.get("result")

def _verdict_r1(exp_raw: int, exp_asset: str, exp_to: str, min_conf: int, prior_claim: str | None, has_rcpt: bool,
                rcpt: Any, head_blk: int | None, fin_blk: int | None = None, rcpt_err: str | None = None) -> tuple[str, str]:
    if exp_raw <= 0 or min_conf < 1: return "REJECT_INVALID_PARAMS", "expected_min_raw and min_confirmations must be >= 1"
    if prior_claim is not None: return "REJECT_REPLAY", f"tx_hash already claimed by {prior_claim}"
    if head_blk is None or not has_rcpt:
        return "UNREAD_RPC", (f"receipt RPC error: {sanitize_error(rcpt_err)}" if rcpt_err else "head_block or receipt unavailable")
    if rcpt is None: return "REJECT_TX_NOT_FOUND", "null receipt on node"
    if not isinstance(rcpt, dict): return "UNREAD_RPC", "malformed receipt payload"
    if rcpt.get("blockNumber") is None: return "UNREAD_RPC", "pending receipt without blockNumber"
    if str(rcpt.get("status", "")).lower() != "0x1": return "REJECT_REVERTED_TX", f"status={rcpt.get('status')}"
    raw_logs = rcpt.get("logs")
    if not isinstance(raw_logs, list): return "UNREAD_RPC", "malformed receipt logs"
    try:
        tx_blk, matched_raw, other_asset, other_to = parse_uint(rcpt["blockNumber"]), 0, False, False
        for lg in raw_logs:
            if not isinstance(lg, dict): continue
            topics = lg.get("topics")
            if not isinstance(topics, list) or len(topics) != 3 or str(topics[0]).lower() != ERC20_TRANSFER_TOPIC: continue
            to_addr, asset_addr, amt = topic_to_addr(topics[2]), str(lg.get("address", "")).lower(), parse_uint(lg.get("data") or "0x0")
            if asset_addr == exp_asset and to_addr == exp_to: matched_raw += amt
            elif to_addr == exp_to and amt > 0: other_asset = True
            elif asset_addr == exp_asset and amt > 0: other_to = True
    except ValueError as exc: return "UNREAD_RPC", f"malformed receipt field: {exc}"
    if matched_raw < exp_raw:
        if matched_raw > 0: return "REJECT_UNDERPAID", f"matched_raw={matched_raw} < {exp_raw}"
        if other_asset: return "REJECT_WRONG_ASSET", "recipient paid in unexpected asset contract"
        if other_to: return "REJECT_WRONG_RECIPIENT", "expected asset sent to different recipient"
        return "REJECT_NO_TRANSFER", "no matching ERC-20 Transfer log"
    confs = max(0, head_blk - tx_blk + 1)
    if confs < min_conf: return "HOLD_UNCONFIRMED", f"confirmations={confs} < {min_conf}"
    if fin_blk is not None and tx_blk > fin_blk: return "HOLD_UNCONFIRMED", f"block={tx_blk} not finalized (finalized={fin_blk})"
    return "VERIFIED", f"block={tx_blk} matched_raw={matched_raw}"

def eval_r1_deposit_proofs(conn: sqlite3.Connection, claims: list[dict[str, Any]], receipts: dict[str, Any], head_blk: int | None,
                           finalized_blk: int | None = None, receipt_errors: dict[str, str] | None = None) -> list[dict[str, Any]]:
    results, err_map = [], (receipt_errors or {})
    add = lambda cid, txh, v, r: results.append({"claim_id": cid, "tx_hash": txh, "verdict": v, "reason": r})
    q = ("SELECT claim_id FROM deposit_claims WHERE chain=? AND tx_hash=? AND claim_id!=? "
         "AND verdict IN ('VERIFIED','HOLD_UNCONFIRMED') LIMIT 1")
    for c in claims:
        if not isinstance(c, dict): add("", "", "REJECT_INVALID_PARAMS", "claim must be an object"); continue
        cid, raw_tx = str(c.get("claim_id", "")).strip(), str(c.get("tx_hash", "")).strip().lower()
        if not cid: add("", raw_tx, "REJECT_INVALID_PARAMS", "claim_id must not be empty"); continue
        existing = conn.execute("SELECT * FROM deposit_claims WHERE claim_id=?", (cid,)).fetchone()
        try:
            chain = str(c["chain"]).strip().lower()
            if chain not in SUPPORTED_CHAINS: raise ValueError(f"unsupported chain: {chain or '<empty>'}")
            tx_h, exp_asset = norm_hex(c["tx_hash"], 64, "tx_hash"), norm_hex(c["expected_asset"], 40, "asset")
            exp_to, exp_raw = norm_hex(c["expected_to"], 40, "recipient"), parse_uint(c["expected_min_raw"])
            min_conf = parse_uint(c.get("min_confirmations", 1))
        except (KeyError, ValueError, TypeError) as exc: add(cid, raw_tx, "REJECT_INVALID_PARAMS", str(exc)); continue
        if existing:
            if existing[1:7] != (chain, tx_h, exp_asset, exp_to, str(exp_raw), min_conf):
                add(cid, tx_h, "REJECT_CLAIM_CONFLICT", "claim_id reused with altered fields"); continue
            if existing[7] not in REEVAL_VERDICTS: add(cid, tx_h, existing[7], existing[8]); continue
        prior = conn.execute(q, (chain, tx_h, cid)).fetchone()
        verdict, reason = _verdict_r1(exp_raw, exp_asset, exp_to, min_conf, prior[0] if prior else None,
                                      tx_h in receipts, receipts.get(tx_h), head_blk, finalized_blk, err_map.get(tx_h))
        if verdict != "REJECT_INVALID_PARAMS":
            conn.execute(SQL_INS_CLAIM, (cid, chain, tx_h, exp_asset, exp_to, str(exp_raw), min_conf, verdict, reason))
        add(cid, tx_h, verdict, reason)
    conn.commit()
    return results

def eval_r2_outflow_spikes(conn: sqlite3.Connection, cfg: dict[str, Any]) -> dict[str, Any]:
    if cfg.get("unread_error"): return {"status": "UNREAD_RPC", "error": str(cfg["unread_error"]), "baseline_samples": 0, "findings": []}
    chain, asset = str(cfg["chain"]).strip().lower(), norm_hex(cfg["asset_contract"], 40, "asset")
    sender, min_floor = norm_hex(cfg["sender"], 40, "sender"), parse_uint(cfg.get("min_floor_raw", "1"))
    mult, min_samples = max(1, parse_uint(cfg.get("spike_multiplier", 5))), max(1, parse_uint(cfg.get("min_baseline_samples", 3)))
    new_cp_min, cand_keys = parse_uint(cfg.get("new_counterparty_min_raw", str(min_floor))), []
    for sql, rows, track in ((SQL_INS_BASE, cfg.get("baseline", []), False), (SQL_INS_CAND, cfg.get("candidates", []), True)):
        for r in rows:
            tx_h, lidx = norm_hex(r["tx_hash"], 64, "tx_hash"), int(r["log_index"])
            conn.execute(sql, (chain, tx_h, lidx, int(r["block_number"]), asset, sender,
                               norm_hex(r["recipient"], 40, "recipient"), str(parse_uint(r["amount_raw"]))))
            if track: cand_keys.append((tx_h, lidx))
    conn.commit()
    q_base = "SELECT amount_raw, recipient FROM erc20_outflows WHERE chain=? AND asset_contract=? AND sender=? AND is_baseline=1"
    base_rows = conn.execute(q_base, (chain, asset, sender)).fetchall()
    vals, known_rcpts = sorted(int(r[0]) for r in base_rows if int(r[0]) > 0), {r[1] for r in base_rows}
    if len(vals) < min_samples: return {"status": "INSUFFICIENT_BASELINE", "baseline_samples": len(vals), "findings": []}
    median_raw = vals[len(vals) // 2] if len(vals) % 2 else (vals[len(vals) // 2 - 1] + vals[len(vals) // 2]) // 2
    q_cand = "SELECT block_number, recipient, amount_raw FROM erc20_outflows WHERE chain=? AND tx_hash=? AND log_index=? AND is_baseline=0"
    findings: list[dict[str, Any]] = []
    for tx_h, lidx in cand_keys:
        row = conn.execute(q_cand, (chain, tx_h, lidx)).fetchone()
        if not row or int(row[2]) < min_floor: continue
        blk, rcpt, amt = row[0], row[1], int(row[2])
        verdict = ("ALERT_OUTFLOW_SPIKE" if amt >= mult * median_raw
                   else ("ALERT_NEW_COUNTERPARTY" if known_rcpts and rcpt not in known_rcpts and amt >= new_cp_min else "NORMAL_FLOW"))
        findings.append({"tx_hash": tx_h, "block": blk, "recipient": rcpt, "amount_raw": str(amt),
                         "ratio_vs_median": round(amt / median_raw, 2), "verdict": verdict})
    return {"status": "EVALUATED", "baseline_samples": len(vals), "median_raw": str(median_raw), "findings": findings}

def _valid_obs(val: Any) -> bool: return isinstance(val, int) and not isinstance(val, bool) and val >= 0

def eval_r3_rpc_state(conn: sqlite3.Connection, probes: list[dict[str, Any]], max_lag: int = 3) -> list[dict[str, Any]]:
    by_chain: dict[str, list[tuple[int, str]]] = {}
    for p in probes:
        if p.get("ok") and _valid_obs(p.get("block_number")) and _valid_obs(p.get("observed_transfers")):
            by_chain.setdefault(str(p["chain"]).strip().lower(), []).append((int(p["block_number"]), redact_endpoint(str(p["endpoint"]))))
    ref_by_ch = {ch: max(b for b, _ in rows) for ch, rows in by_chain.items()}
    fresh_eps = {ch: {ep for b, ep in rows if ref_by_ch[ch] - b <= max_lag} for ch, rows in by_chain.items()}
    out, q_ins = [], ("INSERT INTO rpc_read_audit (probe_id, chain, endpoint, block_number, reference_block, "
                      "lag_blocks, read_state, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    for p in probes:
        pid, chain = str(p["probe_id"]), str(p["chain"]).strip().lower()
        ep, obs, ref_blk = redact_endpoint(str(p["endpoint"])), p.get("observed_transfers"), ref_by_ch.get(chain)
        if not p.get("ok") or not _valid_obs(p.get("block_number")) or not _valid_obs(obs):
            blk, lag, state, detail = None, None, "UNREAD_ERROR", sanitize_error(str(p.get("error") or "missing block or transfers"))
        else:
            blk, lag = int(p["block_number"]), (ref_blk - int(p["block_number"])) if ref_blk is not None else 0
            if lag > max_lag: state, detail = "STALE_RPC", f"lag={lag} blocks > max_lag={max_lag}"
            elif len(fresh_eps.get(chain, ())) < 2:
                state, detail = "UNVERIFIED_SINGLE_PEER", f"block={blk} (single fresh peer, lag unverified), transfers={obs}"
            else: state, detail = ("NO_MOVEMENT_VERIFIED" if obs == 0 else "VERIFIED_ACTIVE"), f"block={blk} (lag={lag}), transfers={obs}"
        conn.execute(q_ins, (pid, chain, ep, blk, ref_blk, lag, state, detail))
        out.append({"probe_id": pid, "block": blk, "lag": lag, "read_state": state, "detail": detail})
    conn.commit()
    return out

def eval_r4_alert_triage(conn: sqlite3.Connection, items: list[dict[str, Any]], keywords: list[str], unread_error: str | None = None):
    kw_low = [k.lower().strip() for k in keywords if k.strip()]
    q_prev = "SELECT vendor, product, title, first_published, ransomware_flag, triage_decision FROM security_alerts WHERE dedup_key=?"
    for it in items:
        g = lambda k, d="": str(it.get(k, d)).strip()
        src, vendor, product = g("source", "unknown").lower(), g("vendor"), g("product")
        title, dt, ransom = g("title"), g("date"), int(bool(it.get("ransomware")))
        cve, txh = CVE_RE.search(title), INLINE_TX_RE.search(title)
        if cve: dkey, kkind = cve.group(1).upper(), "cve"
        elif txh: dkey, kkind = txh.group(1).lower(), "tx_hash"
        else: dkey, kkind = f"fp:{hashlib.sha256(f'{vendor.lower()}|{product.lower()}|{dt}'.encode()).hexdigest()[:16]}", "fingerprint"
        conn.execute("INSERT OR IGNORE INTO alert_sources VALUES (?, ?)", (dkey, src))
        srcs = [r[0] for r in conn.execute("SELECT source_name FROM alert_sources WHERE dedup_key=? ORDER BY source_name", (dkey,))]
        prev = conn.execute(q_prev, (dkey,)).fetchone()
        dates = [d for d in (dt, prev[3] if prev else "") if d]
        first_dt, merged_ransom = (min(dates) if dates else ""), (max(ransom, int(prev[4])) if prev else ransom)
        hay = f"{vendor} {product} {title} {prev[0] if prev else ''} {prev[1] if prev else ''} {prev[2] if prev else ''}".lower()
        in_scope = any(k in hay for k in kw_low) or (prev is not None and prev[5] != "ARCHIVED_OUT_OF_SCOPE")
        decision = ("ACTION_PRIORITY" if (merged_ransom == 1 or kkind == "tx_hash" or len(srcs) >= 2)
                    else "ACTION_REVIEW") if in_scope else "ARCHIVED_OUT_OF_SCOPE"
        conn.execute("INSERT OR REPLACE INTO security_alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (dkey, kkind, (prev[0] if prev and prev[0] else vendor), (prev[1] if prev and prev[1] else product),
                      (prev[2] if prev and prev[2] else title), first_dt, len(srcs), ",".join(srcs), merged_ransom, decision))
    conn.commit()
    counts = dict(conn.execute("SELECT triage_decision, COUNT(*) FROM security_alerts GROUP BY triage_decision").fetchall())
    q_top = ("SELECT dedup_key, key_kind, sources_csv, first_published, title FROM security_alerts "
             "WHERE triage_decision='ACTION_PRIORITY' ORDER BY first_published DESC, dedup_key LIMIT 5")
    top = [{"dedup_key": r[0], "kind": r[1], "sources": r[2], "date": r[3],
            "title": (f"{r[4][:77]}..." if len(r[4]) > 80 else r[4])} for r in conn.execute(q_top)]
    return {"status": "UNREAD_FEED" if unread_error else "EVALUATED", **({"error": unread_error} if unread_error else {}),
            "ingested_rows": len(items), "unique_alerts": sum(counts.values()), "counts": counts, "top_priority": top}

def build_live_dataset(rpc_primary: str, rpc_secondary: str, kev_url: str) -> dict[str, Any]:
    probes, used_pids = [], set()
    for ep, d_ep, d_pid, fb in ((rpc_primary, DEFAULT_RPC_PRIMARY, "eth-publicnode", "eth-primary"),
                                (rpc_secondary, DEFAULT_RPC_SECONDARY, "eth-drpc", "eth-secondary")):
        slug = re.sub(r"[^a-z0-9.-]+", "-", (urllib.parse.urlparse(ep.strip()).hostname or "").lower()).strip(".-")
        pid = d_pid if ep == d_ep else ((slug if slug.startswith("eth") else f"eth-{slug}") if slug else fb)
        pid = f"{pid}-2" if pid in used_pids else pid; used_pids.add(pid)
        base_p = {"probe_id": pid, "chain": "ethereum", "endpoint": ep}
        try:
            blk = parse_uint(rpc_call(ep, "eth_blockNumber", []))
            q_logs = rpc_call(ep, "eth_getLogs", [{"fromBlock": hex(blk), "toBlock": hex(blk),
                                                   "address": ETH_USDC, "topics": [ERC20_TRANSFER_TOPIC]}])
            if not isinstance(q_logs, list): raise ValueError("eth_getLogs did not return a list")
            probes.append({**base_p, "ok": True, "block_number": blk, "observed_transfers": len(q_logs)})
        except FETCH_ERRORS as exc: probes.append({**base_p, "ok": False, "error": sanitize_error(str(exc))})
    healthy = [p for p in probes if p.get("ok") and p.get("block_number") is not None]
    best = max(healthy, key=lambda p: int(p["block_number"])) if healthy else None
    active_rpc, head_blk = (str(best["endpoint"]), int(best["block_number"])) if best else (None, None)
    u3, dai_to = UNIV3_USDC_WETH_POOL, "0x5a209e1dda43cd42a0867b14c740b14fe4c1068b"
    tx1 = "0xd941dc779d2a58a5488cab266ef5cd538652b36d150e7368d3b5dd1d6b941b7d"
    tx3 = "0x2bef3952ce17f9dffdfd3c6df1cfdbc355796a8cff600afc52f7371ba7597b73"
    tx1_up = "0x" + tx1[2:].upper()
    claims = [{"claim_id": i, "chain": "ethereum", "tx_hash": h, "expected_asset": a, "expected_to": t, "expected_min_raw": m,
               "min_confirmations": 6} for i, h, a, t, m in (
        ("LIVE-CLM-1", tx1, ETH_USDC, u3, "14950000000"), ("LIVE-CLM-2", tx1_up, ETH_USDC, u3, "14950000000"),
        ("LIVE-CLM-3", tx3, ETH_DAI, dai_to, "3700000000000000000000"))]
    receipts, receipt_errors, base_rows, cand_rows, finalized_blk = {}, {}, [], [], None
    r2_err = None if active_rpc else "no healthy RPC endpoint"
    if active_rpc and head_blk is not None:
        try:
            fin = rpc_call(active_rpc, "eth_getBlockByNumber", ["finalized", False])
            if isinstance(fin, dict) and fin.get("number") is not None: finalized_blk = parse_uint(fin["number"])
        except FETCH_ERRORS: finalized_blk = None
        for txh in sorted({norm_hex(c["tx_hash"], 64, "tx_hash") for c in claims}):
            try: receipts[txh] = rpc_call(active_rpc, "eth_getTransactionReceipt", [txh])
            except FETCH_ERRORS as exc: receipt_errors[txh] = sanitize_error(str(exc))
        try:
            logs = rpc_call(active_rpc, "eth_getLogs", [{"fromBlock": hex(max(0, head_blk - 60)), "toBlock": hex(head_blk),
                "address": ETH_USDC, "topics": [ERC20_TRANSFER_TOPIC, "0x" + u3[2:].rjust(64, "0")]}])
            if not isinstance(logs, list): raise ValueError("eth_getLogs did not return a list")
            for lg in logs:
                topics = lg.get("topics") if isinstance(lg, dict) else None
                rcpt = topic_to_addr(topics[2]) if isinstance(topics, list) and len(topics) == 3 else None
                if not rcpt: continue
                blk_n = parse_uint(lg.get("blockNumber"))
                row = {"tx_hash": norm_hex(lg.get("transactionHash"), 64, "tx_hash"), "log_index": parse_uint(lg.get("logIndex")),
                       "block_number": blk_n, "recipient": rcpt, "amount_raw": str(parse_uint(lg.get("data") or "0x0"))}
                (base_rows if blk_n <= head_blk - 15 else cand_rows).append(row)
        except FETCH_ERRORS as exc: r2_err = sanitize_error(str(exc))
    alerts, kev_err = [], None
    try:
        kev_doc = fetch_https_json(kev_url, timeout=15)
        vulns = kev_doc.get("vulnerabilities") if isinstance(kev_doc, dict) else None
        if not isinstance(vulns, list): raise ValueError("Malformed CISA KEV vulnerabilities list")
        alerts = [{"source": "cisa-kev", "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
                   "title": f"{v.get('cveID', '')} {v.get('vulnerabilityName', '')}".strip(), "date": v.get("dateAdded", ""),
                   "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"} for v in vulns if isinstance(v, dict)]
    except FETCH_ERRORS as exc: kev_err = sanitize_error(str(exc))
    outflows = {"chain": "ethereum", "asset_contract": ETH_USDC, "sender": u3, "min_floor_raw": "100000000", "spike_multiplier": 5,
                "new_counterparty_min_raw": "25000000000", "baseline": base_rows, "candidates": cand_rows}
    if r2_err: outflows["unread_error"] = r2_err
    al_cfg: dict[str, Any] = {"watchlist_keywords": ["linux", "openssh", "openssl", "nginx", "chromium", "docker"], "items": alerts}
    if kev_err: al_cfg["unread_error"] = kev_err
    return {"head_block": head_blk, "finalized_block": finalized_blk, "receipts": receipts, "receipt_errors": receipt_errors,
            "claims": claims, "rpc_probes": probes, "outflows": outflows, "alerts": al_cfg}

def compute_exit_code(report: dict[str, Any]) -> int:
    r1, r2, r3, r4 = report["r1_deposit_proofs"], report["r2_outflow_spikes"], report["r3_rpc_read_state"], report["r4_alert_triage"]
    if (any(r["verdict"] in BLIND_SPOT_STATES for r in r1) or r2.get("status") in BLIND_SPOT_STATES
            or any(p["read_state"] in BLIND_SPOT_STATES for p in r3) or r4.get("status") in BLIND_SPOT_STATES): return 3
    if (any(r["verdict"].startswith(("REJECT_", "HOLD_")) for r in r1)
            or any(f["verdict"].startswith("ALERT_") for f in r2.get("findings", []))
            or r4.get("counts", {}).get("ACTION_PRIORITY", 0) > 0): return 2
    return 0

def main() -> int:
    ap = _CLIParser(description="Deterministic on-chain anomaly & public alert checks (stdlib + SQLite)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="Run against local JSON fixture (default)")
    mode.add_argument("--live", action="store_true", help="Run read-only checks against public Ethereum RPCs and CISA KEV")
    for fl, df in (("--fixture", str(Path(__file__).resolve().parent / "fixtures" / "sample_inputs.json")), ("--db", ":memory:"),
                   ("--rpc-primary", DEFAULT_RPC_PRIMARY), ("--rpc-secondary", DEFAULT_RPC_SECONDARY), ("--kev-url", DEFAULT_KEV_URL)):
        ap.add_argument(fl, default=df)
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    args = ap.parse_args()
    try:
        if args.live: data = build_live_dataset(args.rpc_primary, args.rpc_secondary, args.kev_url)
        else:
            data = json.loads(Path(args.fixture).read_text(encoding="utf-8"))
            if not isinstance(data, dict): raise ValueError("Fixture root must be a JSON object")
            data["receipts"] = {norm_hex(k, 64, "tx_hash"): v for k, v in data.get("receipts", {}).items()}
        with contextlib.closing(sqlite3.connect(args.db)) as conn:
            conn.executescript(SCHEMA_SQL); al = data["alerts"]
            report = {"mode": "live" if args.live else "offline",
                      "r1_deposit_proofs": eval_r1_deposit_proofs(conn, data["claims"], data["receipts"], data.get("head_block"),
                                                                  data.get("finalized_block"), data.get("receipt_errors")),
                      "r2_outflow_spikes": eval_r2_outflow_spikes(conn, data["outflows"]),
                      "r3_rpc_read_state": eval_r3_rpc_state(conn, data["rpc_probes"]),
                      "r4_alert_triage": eval_r4_alert_triage(conn, al["items"], al["watchlist_keywords"], al.get("unread_error"))}
    except (*FETCH_ERRORS, KeyError, TypeError, sqlite3.Error) as exc:
        print(f"ERROR: {sanitize_error(str(exc))}", file=sys.stderr); return 1
    code = compute_exit_code(report)
    if args.json: print(json.dumps(report, indent=2)); return code
    print(f"=== Mode: {report['mode'].upper()} ===\n[R1] Deposit proof integrity:")
    for r in report["r1_deposit_proofs"]: print(f"  {r['claim_id'] or '<empty>'}: {r['verdict']} ({r['reason']})")
    r2, r4 = report["r2_outflow_spikes"], report["r4_alert_triage"]
    med = r2.get("median_raw", "n/a")
    print(f"[R2] Outflow spike vs SQLite baseline: status={r2['status']} samples={r2['baseline_samples']} median_raw={med}")
    for f in r2["findings"]:
        txs = f"{f['tx_hash'][:10]}..{f['tx_hash'][-4:]}"
        print(f"  block={f['block']} tx={txs} raw={f['amount_raw']} ratio={f['ratio_vs_median']}x -> {f['verdict']}")
    print("[R3] RPC read-state guard:")
    for p in report["r3_rpc_read_state"]: print(f"  {p['probe_id']}: {p['read_state']} ({p['detail']})")
    ing, unq, cnt = r4["ingested_rows"], r4["unique_alerts"], r4["counts"]
    print(f"[R4] Public alert dedup & triage: status={r4['status']} ingested={ing} unique={unq} counts={cnt}")
    for a in r4["top_priority"]: print(f"  PRIORITY {a['dedup_key']} [{a['kind']}] sources={a['sources']} ({a['date']}): {a['title']}")
    return code

if __name__ == "__main__": raise SystemExit(main())
