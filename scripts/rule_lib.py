# -*- coding: utf-8 -*-
"""AdGuard filter rule parser / classifier (shared library).

Pure stdlib. Used by merge_local.py (offline, module cache) and
merge_remote.py (CI, fetch from remote URLs).
"""
import os, re, collections

ID_RE = re.compile(r"^[0-9]{1,12}$")

HOSTS_BLOCK_IPS = {"0.0.0.0", "127.0.0.1", "::1", "::", "127.0.0.0"}
LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
               "local", "broadcasthost", "hostname", "localhost4", "localhost4.localdomain4",
               "localhost6", "localhost6.localdomain6"}
COSMETIC_RE = re.compile(r"(?:^|\s)#(?:@?#|\?#|@\?#|\$#|@\$#|%#|@%#|##)")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_\-]{0,62}[a-z0-9_])?\.)+[a-z0-9_\-]{2,63}$")
IP_RE = re.compile(r"^[0-9.]+$|^[0-9a-f:]+$")
DOMAIN_ANCHOR_RE = re.compile(r"^\|\|([A-Za-z0-9_.\-*]+?)(\^?)(\$[^$]*)?$")


def read_lines(path):
    raw = open(path, "rb").read()
    return split_lines(raw)


def split_lines(raw):
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", "replace")
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def classify(line):
    """Classify one rule line. Returns dict with kind / canonical / root."""
    s = line.strip()
    if not s:
        return {"kind": "blank"}
    if s.startswith("["):
        return {"kind": "header"}
    if s.startswith("!"):
        return {"kind": "comment"}
    if s.startswith("#"):
        if COSMETIC_RE.search(s) or s.startswith("##"):
            return {"kind": "cosmetic"}
        return {"kind": "comment"}
    if s.startswith("@@"):
        m = DOMAIN_ANCHOR_RE.match(s[2:])
        if m:
            dom = m.group(1).lower()
            if "*" not in dom and not IP_RE.match(dom):
                return {"kind": "exception", "canonical": "@@||%s^%s" % (dom, m.group(3) or ""),
                        "root": dom, "mods": m.group(3) or ""}
        return {"kind": "exception_other", "canonical": s.lower()}
    # hosts-style: "IP host [host ...] [# comment]"
    m = re.match(r"^(\S+)\s+(.+?)(?:\s+#.*)?$", s)
    if m and (IP_RE.match(m.group(1)) or m.group(1).lower() == "localhost"):
        ip = m.group(1).lower()
        hosts = m.group(2).split()
        verdict = "hosts_block" if ip in HOSTS_BLOCK_IPS else "hosts_rewrite"
        return {"kind": verdict, "ip": ip, "hosts": [h.lower() for h in hosts]}
    if s.startswith("/") and s.count("/") >= 2:
        return {"kind": "adblock_regex", "canonical": s}
    if "##" in s or re.search(r"#(?:@?#|\?#|\$#|%#)", s):
        return {"kind": "cosmetic"}
    if s.startswith("||"):
        m = DOMAIN_ANCHOR_RE.match(s)
        if m:
            dom = m.group(1).lower()
            if "*" not in dom and not IP_RE.match(dom):
                mod = m.group(3) or ""
                return {"kind": "adblock_domain", "canonical": "||%s^%s" % (dom, mod),
                        "root": dom, "has_caret": m.group(2) == "^", "mods": mod}
        return {"kind": "adblock_other", "canonical": s.lower()}
    if s.startswith("|") or "*" in s or "^" in s or "$" in s or "/" in s:
        return {"kind": "adblock_other", "canonical": s.lower()}
    if DOMAIN_RE.match(s.lower()):
        return {"kind": "bare_domain", "canonical": "||%s^" % s.lower(), "root": s.lower()}
    return {"kind": "invalid", "canonical": s.lower()}


def collect(lines):
    """Bucket rule lines into DNS-relevant sets.

    Returns (domains, exceptions, wildcard, regexes, rewrites, kinds).
    domains / exceptions are canonical strings; rewrites maps host -> (ip, comment).
    Cosmetic rules, comments, headers and invalid lines are dropped.
    """
    domains = set()
    exceptions = set()
    wildcard = set()
    regexes = set()
    rewrites = collections.OrderedDict()
    kinds = collections.Counter()
    for ln in lines:
        info = classify(ln)
        k = info["kind"]
        kinds[k] += 1
        s = ln.strip()
        if k == "hosts_block":
            for h in info["hosts"]:
                if DOMAIN_RE.match(h):
                    domains.add("||%s^" % h)
        elif k == "hosts_rewrite":
            for h in info["hosts"]:
                if DOMAIN_RE.match(h) and h not in rewrites:
                    comment = ""
                    m = re.search(r"#(.*)$", s)
                    if m:
                        comment = "#" + m.group(1).strip()
                    rewrites[h] = (info["ip"], comment)
        elif k in ("adblock_domain", "bare_domain"):
            # Keep the full modifier string. Dropping it would change behavior:
            # $important outranks exceptions, $third-party/scoped rules must not
            # widen into global blocks, and DNS-ignored modifiers must stay
            # scoped (the merged file must behave like the module's own filters).
            mods = info.get("mods") or ""
            domains.add("||%s^%s" % (info["root"], mods))
        elif k == "exception":
            # Same for exceptions: keep $important and every scoping modifier;
            # turning "@@||d^$generichide" into a global allow would over-allow.
            mods = info.get("mods") or ""
            exceptions.add("@@||%s^%s" % (info["root"], mods))
        elif k == "exception_other":
            if not re.search(r"#[@$%?]#|\$generichide|\$elemhide|\$content|\$csp|stealth=|\$app=", s):
                wildcard.add(s)
        elif k == "adblock_regex":
            regexes.add(s)
        elif k == "adblock_other":
            wildcard.add(s)
    return domains, exceptions, wildcard, regexes, rewrites, kinds


def merge_sources(sources):
    """sources: list of (name, lines). Returns merged buckets + per-source stats."""
    all_domains = {}
    all_exceptions = {}
    all_wildcard = {}
    all_regexes = {}
    all_rewrites = {}
    per_source = []
    raw_total = 0
    for name, lines in sources:
        d, e, w, r, rw, kinds = collect(lines)
        raw_total += len(d) + len(e) + len(w) + len(r) + len(rw)
        for bucket, store in ((d, all_domains), (e, all_exceptions),
                              (w, all_wildcard), (r, all_regexes)):
            for rule in bucket:
                store.setdefault(rule, []).append(name)
        for host, val in rw.items():
            all_rewrites.setdefault(host, val)
        per_source.append({
            "name": name, "block": len(d), "exception": len(e),
            "wildcard": len(w), "regex": len(r), "rewrite": len(rw),
            "kinds": dict(kinds),
        })
    return {
        "domains": all_domains, "exceptions": all_exceptions,
        "wildcard": all_wildcard, "regexes": all_regexes,
        "rewrites": all_rewrites, "per_source": per_source,
        "raw_total": raw_total,
    }


def emit_merged(merged, user_rules, out):
    """Write merged rules file content to a list of lines (no trailing newline handling)."""
    domains = merged["domains"]
    exceptions = merged["exceptions"]
    wildcard = merged["wildcard"]
    regexes = merged["regexes"]
    total = len(domains) + len(exceptions) + len(wildcard) + len(regexes) + len(merged["rewrites"]) + len(user_rules)
    out.append("! Title: AdGuard merged ad-blocking rules (deduplicated)")
    out.append("! Total unique rules: %d" % total)
    out.append("! NOTE: DNS-level filtering; cosmetic rules dropped")
    out.append("")
    out.append("! ---- user_rules (%d) ----" % len(user_rules))
    out.extend(user_rules)
    out.append("")
    out.append("! ---- domain exceptions (%d) ----" % len(exceptions))
    out.extend(sorted(exceptions))
    out.append("")
    out.append("! ---- blocking domains (%d) ----" % len(domains))
    out.extend(sorted(domains))
    out.append("")
    block_wild = sorted(r for r in wildcard if not r.startswith("@@"))
    allow_wild = sorted(r for r in wildcard if r.startswith("@@"))
    out.append("! ---- wildcard / URL blocking rules (%d) ----" % len(block_wild))
    out.extend(block_wild)
    out.append("")
    out.append("! ---- wildcard / URL exception rules (%d) ----" % len(allow_wild))
    out.extend(allow_wild)
    out.append("")
    out.append("! ---- regex rules (%d) ----" % len(regexes))
    out.extend(sorted(regexes))
    return total


def emit_rewrites(merged, out):
    for host, (ip, comment) in sorted(merged["rewrites"].items()):
        out.append("%s %s%s" % (ip, host, ("  " + comment) if comment else ""))


def stats_text(merged, user_rules_count, total):
    lines = []
    lines.append("raw rule instances: %d" % merged["raw_total"])
    lines.append("merged unique total (incl. user_rules %d): %d" % (user_rules_count, total))
    lines.append("  blocking domains: %d" % len(merged["domains"]))
    lines.append("  domain exceptions: %d" % len(merged["exceptions"]))
    lines.append("  wildcard/url rules: %d (block %d / exception %d)" % (
        len(merged["wildcard"]),
        sum(1 for r in merged["wildcard"] if not r.startswith("@@")),
        sum(1 for r in merged["wildcard"] if r.startswith("@@"))))
    lines.append("  regex rules: %d" % len(merged["regexes"]))
    lines.append("  hosts rewrites: %d" % len(merged["rewrites"]))
    block_set = {d[2:].split("^")[0] for d in merged["domains"]}
    exc_set = {e[4:].split("^")[0] for e in merged["exceptions"]}
    conflicts = block_set & exc_set
    lines.append("  block/exception conflicts: %d (exception wins, both kept)" % len(conflicts))
    lines.append("per-source (name | block | exception | wildcard | regex | rewrite):")
    for row in merged["per_source"]:
        lines.append("  %s | %d | %d | %d | %d | %d" % (
            row["name"], row["block"], row["exception"], row["wildcard"], row["regex"], row["rewrite"]))
    return "\n".join(lines) + "\n"