"""Telegram message and the counts-only public summary (SPEC-001 R2, R4)."""

import json
from collections import Counter

from .model import SEVERITY_ORDER

ICON = {"high": "🔴", "medium": "🟠", "low": "⚪"}
SHOW_IP = {"SIG-02", "SIG-04"}  # R3: the raw address only where the owner may want to block it
MAX_LINES = 40
MAX_CHARS = 4000


def bound(text):
    return text if len(text) <= MAX_CHARS else text[: MAX_CHARS - 12] + "\n… (cut)"


def _line(s, icon, show_ip=True):
    ip = f" ip {s['ip']}" if show_ip and s.get("ip") and s["rule"] in SHOW_IP else ""
    return f"{icon} {s['rule']} {s['detail']}{ip}"


def _sorted(items):
    return sorted(items, key=lambda s: (SEVERITY_ORDER.get(s["severity"], 9), s["id"]))


def message(opened, resolved, open_count, baseline, show_ip=True):
    """show_ip=False gives the copy that may be stored for a retry: no raw address in state (R3)."""
    if baseline is not None:
        counts = ", ".join(f"{k} {v}" for k, v in sorted(baseline.items()))
        lines = [f"Security signals baseline: first run, rules start next run. Rows per source: {counts or 'none'}"]
        if opened:  # only SIG-07 can open on a first run: a source that already fails must be reported
            lines.append("\nOpened:")
            lines += [_line(s, ICON.get(s["severity"], "•"), show_ip) for s in _sorted(opened)]
        return bound("\n".join(lines))
    if not opened and not resolved:
        return None
    head = " · ".join(
        f"{ICON.get(sev, '•')} {n} {sev}"
        for sev, n in sorted(open_count.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))
    )
    changes = [_line(s, ICON.get(s["severity"], "•"), show_ip) for s in _sorted(opened)]
    changes += [_line(s, "✅", show_ip) + " · ปิดแล้ว" for s in _sorted(resolved)]
    # One change reads as one line; several get a count title first.
    lines = changes if len(changes) == 1 else [f"🛡️ Security · เปิดใหม่ {len(opened)} · ปิดแล้ว {len(resolved)}", *changes]
    lines.append(f"เปิดค้าง: {head}" if head else "ไม่มีเรื่องเปิดค้าง")
    if len(lines) > MAX_LINES:
        lines = lines[: MAX_LINES - 1] + [f"… และอีก {len(lines) - MAX_LINES + 1} บรรทัด", lines[-1]]
    return bound("\n".join(lines))


def public_summary(rows, sources, open_signals, opened, resolved):
    """Counts only: no address, hash, path, host, country or subject (AC8)."""
    return json.dumps(
        {
            "rows": rows,
            "sources": sources,
            "open_by_rule": dict(sorted(Counter(s["rule"] for s in open_signals).items())),
            "opened": len(opened),
            "resolved": len(resolved),
        },
        sort_keys=True,
    )
