# -*- coding: utf-8 -*-
"""Fetch remote filter sources, dedupe and merge into rules.txt.

Usage:
    python merge_remote.py [--sources sources.yaml] [--out-dir .] [--cache-dir cache]

- Fetches every source URL listed in sources.yaml (stdlib urllib, retries).
- URLs are restricted to an explicit host allowlist (public rule hosts only);
  redirects are not followed, private/loopback/link-local targets are blocked.
- On fetch failure, falls back to the previous cached copy in cache/ (if any);
  a source with neither fresh data nor cache aborts the run (fail closed).
- Merges block + allow sources into rules.txt (AdGuard syntax, DNS-level).
- Non-blackhole hosts entries go to hosts_rewrites.txt (connectivity fixes).
- user_rules.txt (custom rules) is prepended verbatim, deduplicated.
- Writes stats.txt with per-source counts and overall dedupe numbers.
"""
import argparse
import datetime
import ipaddress
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rule_lib import split_lines, merge_sources, emit_merged, emit_rewrites, stats_text

UA = "Mozilla/5.0 (compatible; agh-rules-merge/1.0)"
MAX_BYTES = 64 * 1024 * 1024  # per-source download cap

# Explicit allowlist of public rule hosts used by sources.yaml.
ALLOWED_HOSTS = {
    "raw.githubusercontent.com",
    "adguardteam.github.io",
    "filters.adtidy.org",
    "gcore.jsdelivr.net",
    "cdn.jsdelivr.net",
    "fastly.jsdelivr.net",
}

# Output/cache filenames must be plain safe names: letters/digits/._- only,
# no path separators, no dot-dot segments.
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # never follow redirects; treat as fetch failure


def validate_url(url):
    """https only, allowlisted host, no credentials, no non-default port,
    and every resolved IP must be public (blocks SSRF / DNS rebinding)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise ValueError("only https URLs allowed: %r" % url)
    if parts.username or parts.password:
        raise ValueError("credentials in URL not allowed")
    host = (parts.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise ValueError("host not in allowlist: %r" % host)
    if parts.port not in (None, 443):
        raise ValueError("non-default port not allowed")
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError("DNS resolution failed for %s: %s" % (host, exc))
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise ValueError("resolved to non-public address: %s -> %s" % (host, ip))
    return url


def parse_sources(path):
    """Minimal YAML subset parser: list of {name, kind, url} mappings."""
    entries = []
    cur = None
    for ln in Path(path).read_text(encoding="utf-8").splitlines():
        if re.match(r"^\s*#", ln) or not ln.strip():
            continue
        m = re.match(r"^\s*-\s+name:\s*(.+)$", ln)
        if m:
            cur = {"name": _unquote(m.group(1))}
            entries.append(cur)
            continue
        m = re.match(r"^\s+(kind|url):\s*(.+)$", ln)
        if m and cur is not None:
            cur[m.group(1)] = _unquote(m.group(2))
    for e in entries:
        validate_url(e.get("url", ""))
        if e.get("kind") not in ("block", "allow", "rewrite"):
            raise ValueError("bad source kind: %r" % (e,))
    return entries


def _unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v


def fetch(url, retries=3, timeout=60):
    validate_url(url)
    opener = urllib.request.build_opener(NoRedirect)
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("response exceeds %d bytes" % MAX_BYTES)
            if not data.strip():
                raise ValueError("empty response")
            return data
        except Exception as exc:  # noqa: BLE001 - retry any fetch error
            last = exc
            time.sleep(2 * (attempt + 1))
    raise RuntimeError("fetch failed after %d attempts: %s (%s)" % (retries, url, last))


def checked_name(filename):
    """Reject anything that is not a plain safe filename (no separators, no '..')."""
    if not SAFE_NAME_RE.match(filename) or ".." in filename:
        raise ValueError("unsafe filename: %r" % filename)
    return filename


def out_path(root, filename):
    """Resolve root/filename and verify it stays inside root."""
    base = Path(root).resolve()
    target = (base / checked_name(filename)).resolve()
    if not target.is_relative_to(base):
        raise ValueError("path escapes output dir: %r" % filename)
    return target


def cache_path(cache_dir, name):
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._") or "source"
    return out_path(cache_dir, checked_name(safe + ".txt"))


def load_user_rules(path):
    p = Path(path)
    if not p.exists():
        return []
    seen = set()
    out = []
    for ln in split_lines(p.read_bytes()):
        s = ln.strip()
        if not s or s.startswith("!"):
            continue
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="sources.yaml")
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--cache-dir", default="cache")
    ap.add_argument("--user-rules", default="user_rules.txt")
    args = ap.parse_args()

    entries = parse_sources(args.sources)
    cache_root = Path(args.cache_dir)
    cache_root.mkdir(parents=True, exist_ok=True)
    sources = []
    failures = []
    for e in entries:
        name = e["name"]
        cp = cache_path(cache_root, name)
        try:
            data = fetch(e["url"])
            cp.write_bytes(data)
            print("[ok] %s (%d bytes)" % (name, len(data)))
        except Exception as exc:  # noqa: BLE001
            if cp.exists():
                data = cp.read_bytes()
                print("[stale] %s: %s -- using cached copy (%d bytes)" % (name, exc, len(data)))
            else:
                print("[FAIL] %s: %s -- no cache available" % (name, exc))
                failures.append(name)
                continue
        sources.append((name, split_lines(data)))

    if failures:
        print("ABORT: %d source(s) unavailable with no cache: %s" % (len(failures), ", ".join(failures)))
        return 1
    if not sources:
        print("ABORT: no sources loaded")
        return 1

    merged = merge_sources(sources)
    user_rules = load_user_rules(args.user_rules)

    rules_lines = []
    total = emit_merged(merged, user_rules, rules_lines)
    rewrite_lines = []
    emit_rewrites(merged, rewrite_lines)

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = ["! Generated: %s" % stamp, "! Sources: %d" % len(sources)]
    rules_lines = header + rules_lines

    out_root = Path(args.out_dir)
    out_path(out_root, "rules.txt").write_text("\n".join(rules_lines) + "\n", encoding="utf-8", newline="\n")
    out_path(out_root, "hosts_rewrites.txt").write_text(
        "\n".join(rewrite_lines) + ("\n" if rewrite_lines else ""), encoding="utf-8", newline="\n")
    out_path(out_root, "stats.txt").write_text(
        stats_text(merged, len(user_rules), total), encoding="utf-8", newline="\n")
    print("merged %d unique rules -> rules.txt" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main())