#!/usr/bin/env python3
"""Shipped-code safety counts and non-rising ratchet for git-bolt-app (SSF QA #4).

    python3 tools/counts.py                   print current counts for working tree
    python3 tools/counts.py --enforce         enforce zero-tolerance & vet ceilings
    python3 tools/counts.py --check BASE [REV]
                                              fail if any ratcheted count exceeds BASE
    python3 tools/counts.py --self-test       prove every check rejects a planted fault
"""

import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

UNSAFE_RE = re.compile(r"\bunsafe\b")
DEBUG_ASSERT_RE = re.compile(r"\bdebug_assert(?:_eq|_ne)?\s*!")
TRUNC_ALLOW_RE = re.compile(r"#!?\s*\[[^\]]*\b(?:allow|expect|warn)\s*[\(\[\{][^)\]}]*\bclippy\s*::\s*cast_possible_truncation\b", re.S)
DROP_IMPL_RE = re.compile(r"\bimpl\b[^{]*\bDrop\b\s+for\b")
CFG_RE = re.compile(r"\bcfg(?:_attr)?!?\s*\(")
RAW_STR_RE = re.compile(r"(?:[bc]?r)(#*)\"")
CHAR_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'")
CFG_TEST_ATTR_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*(?:test|all\s*\((?:[^()]*,)?\s*test\s*(?:,[^()]*)?\))\s*\)\s*\]", re.S)

MAX_CEILINGS = {
    "unsafe_blocks": 0,
    "debug_asserts": 0,
    "truncation_allows": 0,
    "vet_exemptions": 22,
}
RATCHETED = tuple(MAX_CEILINGS.keys())


def strip_comments_and_strings(text):
    """Replace comments, normal/raw strings, and char literals with spaces
    (preserving newlines) so brace depth and regex scans never match literals."""
    out = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            out.append("  ")
            i += 2
            continue
        m_raw = RAW_STR_RE.match(text, i)
        if m_raw and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            hashes = m_raw.group(1)
            end_seq = '"' + hashes
            start_end = m_raw.end()
            out.append(" " * (start_end - i))
            i = start_end
            while i < n:
                if text.startswith(end_seq, i):
                    out.append(" " * len(end_seq))
                    i += len(end_seq)
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        if ch == '"' or (ch in ("b", "c") and nxt == '"' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))):
            if ch in ("b", "c"):
                out.append(" ")
                i += 1
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("\n" if text[i] == "\n" else " ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                elif text[i] == '"':
                    out.append('"')
                    i += 1
                    break
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        if ch == "'":
            m_ch = CHAR_RE.match(text, i)
            if m_ch:
                out.append(" " * (m_ch.end() - i))
                i = m_ch.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _skip_rust_item(cleaned, pos):
    """Advance past stacked outer attributes and the attached Rust item/field
    ending at a balanced top-level `{ ... }`, `;`, `,`, or enclosing `}`."""
    n = len(cleaned)
    i = pos
    while i < n:
        while i < n and cleaned[i].isspace():
            i += 1
        if i < n and cleaned[i] == "#":
            j = i + 1
            while j < n and cleaned[j].isspace():
                j += 1
            if j < n and cleaned[j] == "[":
                depth = 0
                i = j
                while i < n:
                    if cleaned[i] == "[":
                        depth += 1
                    elif cleaned[i] == "]":
                        depth -= 1
                        if depth == 0:
                            i += 1
                            break
                    i += 1
                continue
        break
    brace = 0
    paren = 0
    bracket = 0
    saw_top_brace = False
    while i < n:
        ch = cleaned[i]
        if ch == "{":
            if paren == 0 and bracket == 0:
                saw_top_brace = True
            brace += 1
        elif ch == "}":
            if brace == 0 and paren == 0 and bracket == 0 and not saw_top_brace:
                return i
            if brace > 0:
                brace -= 1
                if saw_top_brace and brace == 0 and paren == 0 and bracket == 0:
                    return i + 1
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch in ";," and not saw_top_brace and brace == 0 and paren == 0 and bracket == 0:
            return i + 1
        i += 1
    return n


def non_test_code(text):
    cleaned = strip_comments_and_strings(text)
    chars = list(cleaned)
    pos = 0
    n = len(cleaned)
    while pos < n:
        m = CFG_TEST_ATTR_RE.search(cleaned, pos)
        if not m:
            break
        end = _skip_rust_item(cleaned, m.end())
        for k in range(m.start(), end):
            if chars[k] != "\n":
                chars[k] = " "
        pos = end
    return "".join(chars)


def count_vet_exemptions(vet_cfg):
    data = tomllib.loads(vet_cfg)
    if "exemptions" not in data:
        return 0
    exemptions = data["exemptions"]
    if not isinstance(exemptions, dict):
        raise ValueError("supply-chain/config.toml: `exemptions` must be a TOML table")
    total = 0
    for crate, entries in exemptions.items():
        if not isinstance(entries, list) or not entries or not all(isinstance(e, dict) for e in entries):
            raise ValueError(f"supply-chain/config.toml: exemptions.{crate} must be a non-empty array of tables")
        total += len(entries)
    return total


def is_shipped_path(rel):
    rel = rel.replace(os.sep, "/")
    return rel == "build.rs" or (rel.startswith("src/") and rel.endswith(".rs"))


def read_tree(rev=None, repo=ROOT):
    files = {}
    if rev is None:
        paths = sorted(glob.glob(os.path.join(repo, "src", "**", "*.rs"), recursive=True))
        build_rs = os.path.join(repo, "build.rs")
        if os.path.isfile(build_rs):
            paths.append(build_rs)
        if not paths:
            sys.exit("counts: FAIL: no shipped Rust files discovered")
        for path in paths:
            rel = os.path.relpath(path, repo).replace(os.sep, "/")
            with open(path, encoding="utf-8") as fh:
                files[rel] = fh.read()
        vet_path = os.path.join(repo, "supply-chain", "config.toml")
        if not os.path.isfile(vet_path):
            sys.exit("counts: FAIL: missing supply-chain/config.toml")
        with open(vet_path, encoding="utf-8") as fh:
            vet_cfg = fh.read()
        return files, vet_cfg

    out = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "--name-only", rev], capture_output=True, text=True, check=True).stdout
    names = sorted(out.splitlines())
    for rel in names:
        if is_shipped_path(rel):
            files[rel] = subprocess.run(["git", "-C", repo, "show", f"{rev}:{rel}"], capture_output=True, text=True, check=True).stdout
    if not files:
        sys.exit(f"counts: FAIL: no shipped Rust files found at {rev}")
    if "supply-chain/config.toml" not in names:
        sys.exit(f"counts: FAIL: missing supply-chain/config.toml at {rev}")
    vet_cfg = subprocess.run(["git", "-C", repo, "show", f"{rev}:supply-chain/config.toml"], capture_output=True, text=True, check=True).stdout
    return files, vet_cfg


def measure_map(files, vet_cfg):
    counts = {
        "unsafe_blocks": 0,
        "debug_asserts": 0,
        "truncation_allows": 0,
        "vet_exemptions": count_vet_exemptions(vet_cfg),
        "drop_impls": 0,
        "shipped_code_lines": 0,
        "cfg_conditions": 0,
    }
    for _rel, text in sorted(files.items()):
        body = non_test_code(text)
        counts["unsafe_blocks"] += len(UNSAFE_RE.findall(body))
        counts["debug_asserts"] += len(DEBUG_ASSERT_RE.findall(body))
        counts["truncation_allows"] += len(TRUNC_ALLOW_RE.findall(body))
        counts["drop_impls"] += len(DROP_IMPL_RE.findall(body))
        counts["cfg_conditions"] += len(CFG_RE.findall(body))
        counts["shipped_code_lines"] += sum(1 for ln in body.splitlines() if ln.strip())
    return counts


def measure(rev=None):
    files, vet_cfg = read_tree(rev)
    return measure_map(files, vet_cfg)


def fmt(counts):
    return ", ".join(f"{k}={v}" for k, v in counts.items())


def check_counts(base_c, rev_c):
    return [f"{k}: {base_c[k]} -> {rev_c[k]}" for k in RATCHETED if rev_c[k] > base_c[k]]


def check_ceilings(counts):
    return [f"{k}={counts[k]} (max {limit})" for k, limit in MAX_CEILINGS.items() if counts[k] > limit]


def _check(cond, msg):
    if not cond:
        sys.exit(f"counts self-test FAIL: {msg}")


def self_test():
    clean = (
        "fn ok(x: u32) -> u32 {\n"
        '    let _r = r#"unsafe { debug_assert!(false); #[allow(clippy::cast_possible_truncation)] }"#;\n'
        "    let _c = '\"';\n"
        "    x\n"
        "}\n"
        "#[cfg(test)]\n"
        "mod t { fn x() { unsafe {} debug_assert!(true); } }\n"
        "#[cfg(all(test, unix))] fn test_only(_: [u8; { 4 }]) { unsafe {} debug_assert!(true); }\n"
    )
    c0 = measure_map({"src/clean.rs": clean}, "")
    _check(not check_ceilings(c0), f"clean fixture triggered ceiling: {c0}")

    resume = (
        'fn a() { let _r = r#"unsafe{}"#; let _c = \'"\'; debug_assert!(true); }\n'
        "#[cfg(test)] mod t { fn ignored() { unsafe {} } } fn shipped_same_line() { unsafe {} }\n"
        "#[cfg(all(test, unix))] mod t2; fn shipped_after_semi() { debug_assert_eq!(1, 1); }\n"
        "struct S { #[cfg(test)] t: u8, } fn shipped_after_field() { debug_assert!(true); }\n"
        "struct S2 { #[cfg(test)] t: u8 } fn shipped_after_last_field() { unsafe {} }\n"
        '#[cfg(all(test = "v"))] fn not_bare_test() { unsafe {} }\n'
    )
    cr = measure_map({"src/resume.rs": resume}, "")
    _check(cr["unsafe_blocks"] == 3, f"expected 3 unsafe blocks, got {cr}")
    _check(cr["debug_asserts"] == 3, f"expected 3 debug_asserts, got {cr}")

    many_vet = "".join(f'[[exemptions.c{i}]]\nversion = "1.0.0"\n' for i in range(MAX_CEILINGS["vet_exemptions"] + 1))
    planted = [
        ("unsafe_blocks", {"src/a.rs": "fn f() { unsafe {} }\n"}, ""),
        ("debug_asserts", {"src/a.rs": "fn f() { debug_assert!(true); }\n"}, ""),
        ("truncation_allows", {"src/a.rs": "# [allow(clippy :: cast_possible_truncation)]\nfn f(x: u64) -> u32 { x as u32 }\n"}, ""),
        ("truncation_allows", {"src/a.rs": "#[allow{clippy::cast_possible_truncation}]\nfn f(x: u64) -> u32 { x as u32 }\n"}, ""),
        ("vet_exemptions", {"src/a.rs": "fn f() {}\n"}, many_vet),
    ]
    for metric, files, vet in planted:
        cm = measure_map(files, vet)
        _check(cm[metric] > 0, f"planted {metric} missed: {cm}")
        _check(check_ceilings(cm), f"ceiling check missed planted {metric}: {cm}")
        _check(check_counts(c0, cm), f"ratchet check missed planted {metric}: {cm}")

    for bad_vet in ('[exemptions]\nfoo = []\n', '[exemptions]\nfoo = "1.0"\n', '[exemptions]\nfoo = [1]\n'):
        rejected = False
        try:
            count_vet_exemptions(bad_vet)
        except ValueError:
            rejected = True
        _check(rejected, f"malformed exemptions TOML was not rejected: {bad_vet!r}")

    with tempfile.TemporaryDirectory() as td:
        env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "-C", td, "init", "-q"], check=True, env=env)
        os.makedirs(os.path.join(td, "src"))
        with open(os.path.join(td, "src", "main.rs"), "w", encoding="utf-8") as fh:
            fh.write("fn main() {}\n")
        subprocess.run(["git", "-C", td, "add", "src/main.rs"], check=True, env=env)
        subprocess.run(["git", "-C", td, "commit", "-q", "-m", "no vet config"], check=True, env=env)
        rejected = False
        try:
            read_tree("HEAD", repo=td)
        except SystemExit:
            rejected = True
        _check(rejected, "read_tree accepted revision missing supply-chain/config.toml")

    print(f"counts self-test: PASS ({len(planted)} planted-fault cases + resume, malformed TOML & missing-config revision checks verified)")


def main(argv):
    ap = argparse.ArgumentParser(description="Shipped-code safety counts and ratchet for git-bolt-app", allow_abbrev=False)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--self-test", action="store_true", help="Prove every check catches a planted violation")
    group.add_argument("--enforce", action="store_true", help="Enforce zero-tolerance and vet ceilings on the working tree")
    group.add_argument("--check", nargs="+", metavar="REV", help="Fail if ratcheted counts at [REV] exceed BASE (1 or 2 args: BASE [REV])")
    group.add_argument("--rev", metavar="REV", help="Print counts at git revision REV")
    args = ap.parse_args(argv)

    if args.self_test:
        self_test()
        return
    if args.enforce:
        counts = measure()
        bad = check_ceilings(counts)
        if bad:
            sys.exit("counts: ceiling violation: " + "; ".join(bad))
        print(f"counts: OK ({fmt(counts)})")
        return
    if args.check is not None:
        if len(args.check) > 2:
            ap.error("--check expects BASE [REV] (at most 2 revisions)")
        base = args.check[0]
        rev = args.check[1] if len(args.check) == 2 else None
        base_c = measure(base)
        rev_c = measure(rev)
        rose = check_counts(base_c, rev_c)
        label = rev[:12] if rev else "worktree"
        if rose:
            sys.exit(f"counts: rose above {base} at {label}: " + "; ".join(rose))
        print(f"counts: non-rising vs {base} ({fmt(rev_c)})")
        return
    print(f"counts: {fmt(measure(args.rev))}")


if __name__ == "__main__":
    main(sys.argv[1:])
