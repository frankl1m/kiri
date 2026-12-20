#!/usr/bin/env python3
"""Mechanical pull request gates for Kiri's test and regression invariants.

1. No silent `KIRI_TEST_*` early-return skips in Rust unit tests:
   Scans `crates/` and `xtask/` for non-`#[ignore]` `#[test]` functions (and
   `#[cfg(test)]` helpers) that read a `KIRI_TEST_*` environment variable not
   spawned by `.env(...)` in the same file and return early instead of running
   or failing. Child-process re-entry helpers that spawn `current_exe()` with
   `.env(...)` in the same file are permitted.

2. Closing issue keywords require a regression entry:
   When `--base` and `--head` (or `PR_TITLE` / `PR_BODY`) are given, every
   same-repo `#N` matched by GitHub's closing keywords (`fix`, `fixes`, `fixed`,
   `close`, `closes`, `closed`, `resolve`, `resolves`, `resolved`) in commit
   messages in `base..head`, `PR_TITLE`, or `PR_BODY` must appear in the second
   column of `tests/regressions.tsv`, unless `--skip-issue-check` is set (from
   the `no-regression-needed` pull request label).

Standard library only.

    python3 scripts/ci/check-pr-gates.py [--base HEAD^1 --head HEAD] [--skip-issue-check]
"""
import argparse
import os
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent.parent

IDENT = re.compile(r"[^\W\d]\w*")
RAW_STR = re.compile(r'(?:b|c)?r(#*)"')
NUMBER = re.compile(r"\d[\w]*(?:\.\d[\w]*)?")
CLOSING_ISSUE = re.compile(
    r"(?<![A-Za-z0-9_/-])(?:fix(?:es|ed)?|clos(?:es|ed)?|resolv(?:es|ed)?):?\s+#([0-9]+)\b",
    re.IGNORECASE,
)
HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)

# KIRI_TEST_REGISTRY selects the container image mirror rather than gating execution.
NON_SKIP_ENVS = frozenset({"KIRI_TEST_REGISTRY"})


class Tok:
    __slots__ = ("kind", "text", "line")

    def __init__(self, kind, text, line):
        self.kind, self.text, self.line = kind, text, line


def tokenize_rust(src):
    toks = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, j, start = 0, i, line
            while j < n:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    if src[j] == "\n":
                        line += 1
                    j += 1
            if depth != 0:
                raise ValueError(f"unclosed block comment from line {start}")
            i = j
        elif (m := RAW_STR.match(src, i)) is not None:
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            if j < 0:
                raise ValueError(f"unclosed raw string from line {line}")
            text = src[i : j + len(close)]
            toks.append(Tok("str", text, line))
            line += text.count("\n")
            i = j + len(close)
        elif c == '"' or (c in "bc" and src.startswith('"', i + 1)):
            j = i + (1 if c == '"' else 2)
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                raise ValueError(f"unclosed string from line {line}")
            text = src[i : j + 1]
            toks.append(Tok("str", text, line))
            line += text.count("\n")
            i = j + 1
        elif c == "'" or (c == "b" and src.startswith("'", i + 1)):
            q = i if c == "'" else i + 1
            if src.startswith("\\", q + 1):
                j = src.find("'", q + 3)
                if j < 0 or "\n" in src[q:j]:
                    raise ValueError(f"unclosed char literal on line {line}")
                toks.append(Tok("char", src[i : j + 1], line))
                i = j + 1
            elif q + 2 < n and src[q + 2] == "'" and src[q + 1] != "\n":
                toks.append(Tok("char", src[i : q + 3], line))
                i = q + 3
            elif c == "'" and (m := IDENT.match(src, q + 1)) is not None:
                toks.append(Tok("life", src[i : m.end()], line))
                i = m.end()
            else:
                toks.append(Tok("punct", c, line))
                i += 1
        elif c == "r" and src.startswith("#", i + 1) and (m := IDENT.match(src, i + 2)) is not None:
            toks.append(Tok("ident", src[i + 2 : m.end()], line))
            i = m.end()
        elif (m := IDENT.match(src, i)) is not None:
            toks.append(Tok("ident", m.group(), line))
            i = m.end()
        elif c.isdigit():
            m = NUMBER.match(src, i)
            toks.append(Tok("num", m.group(), line))
            i = m.end()
        else:
            toks.append(Tok("punct", c, line))
            i += 1
    return toks


def match_brackets(toks):
    opens, closes = "([{", ")]}"
    pairs, stack = {}, []
    for idx, t in enumerate(toks):
        if t.kind != "punct":
            continue
        if t.text in opens:
            stack.append(idx)
        elif t.text in closes:
            if not stack or opens.index(toks[stack[-1]].text) != closes.index(t.text):
                raise ValueError(f"unbalanced {t.text!r} on line {t.line}")
            o = stack.pop()
            pairs[o], pairs[idx] = idx, o
    if stack:
        raise ValueError(f"unclosed {toks[stack[-1]].text!r} from line {toks[stack[-1]].line}")
    return pairs


def str_value(tok):
    t = tok.text
    m = RAW_STR.match(t)
    if m:
        return t[m.end() : len(t) - 1 - len(m.group(1))]
    if t[0] in "bc":
        t = t[1:]
    return t[1:-1].replace("\\\\", "\\").replace('\\"', '"')


def _attr_is_test(tokens):
    if not tokens:
        return False
    if len(tokens) == 1 and tokens[0].kind == "ident" and tokens[0].text == "test":
        return True
    if tokens[-1].kind == "ident" and tokens[-1].text == "test":
        if all(t.kind == "ident" or t.text == ":" for t in tokens[:-1]):
            return True
    if tokens[0].kind == "ident" and tokens[0].text == "cfg_attr":
        return any(t.kind == "ident" and t.text == "test" for t in tokens[1:])
    return False


def _attr_is_ignore(tokens):
    if not tokens:
        return False
    if tokens[0].kind == "ident" and tokens[0].text == "ignore":
        return True
    if tokens[0].kind == "ident" and tokens[0].text == "cfg_attr":
        return any(t.kind == "ident" and t.text == "ignore" for t in tokens[1:])
    return False


def _attr_mentions_cfg_test(tokens):
    if len(tokens) >= 4 and tokens[0].kind == "ident" and tokens[0].text == "cfg":
        return any(t.kind == "ident" and t.text == "test" for t in tokens[1:])
    return False


def _collect_consts(toks, lo, hi):
    """Finds `const NAME: ... = "KIRI_TEST_...";` bindings inside `toks[lo:hi]`."""
    consts = {}
    i = lo
    while i + 5 < hi:
        if toks[i].kind == "ident" and toks[i].text == "const" and toks[i + 1].kind == "ident":
            name = toks[i + 1].text
            j = i + 2
            while j < hi and toks[j].text != ";" and toks[j].text != "=":
                j += 1
            if j + 1 < hi and toks[j].text == "=" and toks[j + 1].kind == "str":
                val = str_value(toks[j + 1])
                if val.startswith("KIRI_TEST_"):
                    consts[name] = val
        i += 1
    return consts


def _resolve_env_arg(toks, arg_lo, arg_hi, consts):
    if arg_lo >= arg_hi:
        return None
    # Direct string literal: "KIRI_TEST_..." or &str reference
    for k in range(arg_lo, min(arg_lo + 3, arg_hi)):
        if toks[k].kind == "str":
            val = str_value(toks[k])
            return val if val.startswith("KIRI_TEST_") and val not in NON_SKIP_ENVS else None
        if toks[k].kind == "ident" and toks[k].text in consts:
            val = consts[toks[k].text]
            return val if val not in NON_SKIP_ENVS else None
    return None


def _collect_spawned_envs(toks, pairs, lo, hi, consts):
    """Finds `KIRI_TEST_*` names passed to `.env(NAME, ...)` in `toks[lo:hi]`."""
    spawned = set()
    i = lo
    while i + 3 < hi:
        if (
            toks[i].text == "."
            and toks[i + 1].kind == "ident"
            and toks[i + 1].text == "env"
            and toks[i + 2].text == "("
            and (i + 2) in pairs
        ):
            close = pairs[i + 2]
            comma = next((k for k in range(i + 3, close) if toks[k].text == ","), close)
            val = _resolve_env_arg(toks, i + 3, comma, consts)
            if val:
                spawned.add(val)
        i += 1
    return spawned


def _collect_env_reads(toks, pairs, lo, hi, consts):
    """Finds `(env_name, line)` read via `var`, `var_os`, or `option_env!` in `toks[lo:hi]`."""
    reads = []
    i = lo
    while i + 2 < hi:
        # var(...) / var_os(...)
        if (
            toks[i].kind == "ident"
            and toks[i].text in ("var", "var_os")
            and toks[i + 1].text == "("
            and (i + 1) in pairs
        ):
            # Exclude method calls like `foo.var(...)` (unless `::var(...)` or bare `var(...)`).
            if i == lo or toks[i - 1].text != ".":
                close = pairs[i + 1]
                val = _resolve_env_arg(toks, i + 2, close, consts)
                if val:
                    reads.append((val, toks[i].line))
        # option_env!("KIRI_TEST_...")
        elif (
            i + 3 < hi
            and toks[i].kind == "ident"
            and toks[i].text == "option_env"
            and toks[i + 1].text == "!"
            and toks[i + 2].text in "([{"
            and (i + 2) in pairs
        ):
            close = pairs[i + 2]
            val = _resolve_env_arg(toks, i + 3, close, consts)
            if val:
                reads.append((val, toks[i].line))
        i += 1
    return reads


def scan_rust_file(text, rel_path):
    """Scans one Rust source file for silent `KIRI_TEST_*` skips in unit tests."""
    try:
        toks = tokenize_rust(text)
        pairs = match_brackets(toks)
    except ValueError as exc:
        return [f"{rel_path}: cannot tokenise Rust source: {exc}"]

    file_consts = _collect_consts(toks, 0, len(toks))
    functions = []  # (fn_name, fn_line, is_test, is_ignored, in_cfg_test, body_lo, body_hi, consts)

    def walk(lo, hi, in_cfg_test, scope_consts):
        local_consts = dict(scope_consts)
        local_consts.update(_collect_consts(toks, lo, hi))
        i = lo
        # Inner `#![cfg(test)]` attribute at module/file top.
        while (
            i + 2 < hi
            and toks[i].text == "#"
            and toks[i + 1].text == "!"
            and toks[i + 2].text == "["
            and (i + 2) in pairs
        ):
            close = pairs[i + 2]
            if _attr_mentions_cfg_test(toks[i + 3 : close]):
                in_cfg_test = True
            i = close + 1

        while i < hi:
            attrs = []
            while (
                i + 1 < hi
                and toks[i].text == "#"
                and toks[i + 1].text == "["
                and (i + 1) in pairs
            ):
                close = pairs[i + 1]
                attrs.append(toks[i + 2 : close])
                i = close + 1
            if i >= hi:
                break
            j = i
            if j < hi and toks[j].kind == "ident" and toks[j].text == "pub":
                j += 1
                if j < hi and toks[j].text == "(" and j in pairs:
                    j = pairs[j] + 1
            while j < hi and toks[j].kind == "ident" and toks[j].text in ("async", "unsafe", "const", "extern"):
                j += 1
                if j < hi and toks[j].kind == "str":
                    j += 1

            item_cfg_test = in_cfg_test or any(_attr_mentions_cfg_test(a) for a in attrs)

            if j + 1 < hi and toks[j].kind == "ident" and toks[j].text == "mod" and toks[j + 1].kind == "ident":
                if j + 2 < hi and toks[j + 2].text == "{" and (j + 2) in pairs:
                    close = pairs[j + 2]
                    walk(j + 3, close, item_cfg_test, local_consts)
                    i = close + 1
                    continue

            if j + 1 < hi and toks[j].kind == "ident" and toks[j].text == "fn" and toks[j + 1].kind == "ident":
                fn_name = toks[j + 1].text
                fn_line = toks[j].line
                # Find the function body `{ ... }` or `;` (for trait declarations).
                k = j + 2
                body_open = None
                while k < hi:
                    if toks[k].text == ";" and body_open is None:
                        i = k + 1
                        break
                    if toks[k].text in "([" and k in pairs:
                        k = pairs[k] + 1
                        continue
                    if toks[k].text == "{" and k in pairs:
                        # Might be inside a `where` bound only if rare; first top-level `{` is the fn body.
                        body_open = k
                        break
                    k += 1
                if body_open is not None:
                    body_close = pairs[body_open]
                    fn_consts = dict(local_consts)
                    fn_consts.update(_collect_consts(toks, body_open + 1, body_close))
                    is_test = any(_attr_is_test(a) for a in attrs)
                    is_ignored = any(_attr_is_ignore(a) for a in attrs)
                    functions.append(
                        (
                            fn_name,
                            fn_line,
                            is_test,
                            is_ignored,
                            item_cfg_test,
                            body_open + 1,
                            body_close,
                            fn_consts,
                        )
                    )
                    # Also walk nested items inside the function body.
                    walk(body_open + 1, body_close, item_cfg_test, fn_consts)
                    i = body_close + 1
                    continue

            if toks[i].text in "([{" and i in pairs:
                i = pairs[i] + 1
            else:
                i += 1

    walk(0, len(toks), False, file_consts)

    # Collect KIRI_TEST_* variables spawned via `.env(...)` in non-ignored functions.
    spawned = set()
    for _name, _line, _is_test, is_ignored, _in_cfg_test, b_lo, b_hi, fn_consts in functions:
        if not is_ignored:
            spawned |= _collect_spawned_envs(toks, pairs, b_lo, b_hi, fn_consts)

    # Map cfg(test) helper functions that read unspawned KIRI_TEST_* variables.
    helper_unspawned = {}
    for fn_name, _fn_line, is_test, is_ignored, in_cfg_test, b_lo, b_hi, fn_consts in functions:
        if is_ignored or is_test or not in_cfg_test:
            continue
        reads = [(v, ln) for v, ln in _collect_env_reads(toks, pairs, b_lo, b_hi, fn_consts) if v not in spawned]
        if reads:
            helper_unspawned[fn_name] = reads

    errors = []
    seen = set()
    for fn_name, fn_line, is_test, is_ignored, in_cfg_test, b_lo, b_hi, fn_consts in functions:
        if is_ignored:
            continue
        body_toks = toks[b_lo:b_hi]
        has_return = any(t.kind == "ident" and t.text == "return" for t in body_toks)
        has_soft_probe = any(
            t.kind == "ident" and t.text in ("ok", "is_err", "is_none", "unwrap_or", "unwrap_or_default", "unwrap_or_else")
            for t in body_toks
        )
        if is_test:
            for env_name, read_line in _collect_env_reads(toks, pairs, b_lo, b_hi, fn_consts):
                if env_name not in spawned and (has_return or has_soft_probe):
                    key = (rel_path, read_line, env_name)
                    if key not in seen:
                        seen.add(key)
                        errors.append(
                            f"{rel_path}:{read_line}: #[test] fn {fn_name} (line {fn_line}) reads {env_name} "
                            "and can return without running; remove the KIRI_TEST_* gate so the test always "
                            "executes, or mark manual-only tests #[ignore]"
                        )
            if has_return and helper_unspawned:
                called = {
                    body_toks[idx].text
                    for idx in range(len(body_toks) - 1)
                    if body_toks[idx].kind == "ident"
                    and body_toks[idx + 1].text == "("
                    and body_toks[idx].text in helper_unspawned
                }
                for helper in sorted(called):
                    for env_name, read_line in helper_unspawned[helper]:
                        key = (rel_path, read_line, env_name)
                        if key not in seen:
                            seen.add(key)
                            errors.append(
                                f"{rel_path}:{read_line}: test helper fn {helper} (called by #[test] fn "
                                f"{fn_name} at line {fn_line}) reads {env_name} for an early-return skip; "
                                "remove the KIRI_TEST_* gate or mark manual-only tests #[ignore]"
                            )
        elif in_cfg_test and has_return:
            for env_name, read_line in _collect_env_reads(toks, pairs, b_lo, b_hi, fn_consts):
                if env_name not in spawned:
                    key = (rel_path, read_line, env_name)
                    if key not in seen:
                        seen.add(key)
                        errors.append(
                            f"{rel_path}:{read_line}: test helper fn {fn_name} (line {fn_line}) reads "
                            f"{env_name} and returns early; silent KIRI_TEST_* skips are banned"
                        )

    return errors


def check_silent_test_skips(repo=REPO):
    repo = pathlib.Path(repo)
    errors = []
    for sub in ("crates", "xtask"):
        base = repo / sub
        if not base.is_dir():
            continue
        for rs_path in sorted(base.rglob("*.rs")):
            rel = rs_path.relative_to(repo).as_posix()
            errors.extend(scan_rust_file(rs_path.read_text(encoding="utf-8"), rel))
    return errors


def extract_closing_issues(text):
    """Returns ordered unique list of `#N` strings matched by GitHub closing keywords."""
    if not text:
        return []
    cleaned = HTML_COMMENT.sub(" ", text)
    seen = set()
    out = []
    for m in CLOSING_ISSUE.finditer(cleaned):
        issue = f"#{int(m.group(1))}"
        if issue not in seen:
            seen.add(issue)
            out.append(issue)
    return out


def regressions_issues(table_path):
    issues = set()
    for line in pathlib.Path(table_path).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) == 3 and re.fullmatch(r"#[0-9]+", cols[1]) and cols[2].strip():
            issues.add(cols[1])
    return issues


def check_closing_issues(repo=REPO, commit_messages=(), pr_title="", pr_body="", table_path=None):
    repo = pathlib.Path(repo)
    table = pathlib.Path(table_path) if table_path is not None else repo / "tests/regressions.tsv"
    covered = regressions_issues(table)
    sources = []
    for msg in commit_messages:
        for issue in extract_closing_issues(msg):
            sources.append((issue, "commit message"))
    for issue in extract_closing_issues(pr_title):
        sources.append((issue, "PR title"))
    for issue in extract_closing_issues(pr_body):
        sources.append((issue, "PR description"))

    by_issue = {}
    order = []
    for issue, where in sources:
        if issue not in by_issue:
            by_issue[issue] = []
            order.append(issue)
        if where not in by_issue[issue]:
            by_issue[issue].append(where)

    errors = []
    for issue in order:
        if issue not in covered:
            places = ", ".join(by_issue[issue])
            errors.append(
                f"tests/regressions.tsv: missing regression check for {issue} (referenced in {places}). "
                f"Add an executable check for {issue} to tests/regressions.tsv, or add the pull request "
                "label no-regression-needed if no regression test applies."
            )
    return errors


AI_COAUTHOR_EMAIL_RE = re.compile(
    r"<\s*[^>]*(?:@anthropic\.com|@openai\.com|copilot@github\.com|cursoragent@cursor\.com|@cursor\.com|@aider\.chat|@augmentcode\.com|@x\.ai|gemini[^@]*@google\.com|\[bot\]@users\.noreply\.github\.com)\s*>",
    re.IGNORECASE,
)
AI_COAUTHOR_NAME_RE = re.compile(
    r"(?:^\s*(?:claude|gemini)\s*<|\b(?:claude\s+(?:code|opus|sonnet|haiku|fable|\d)|anthropic|openai|chatgpt|codex|github\s+copilot|copilot|gemini\s+(?:\d|pro|flash|neon|carbon|argon|hydrogen)|cursor\s+agent|windsurf|aider|devin)\b)",
    re.IGNORECASE,
)
AI_TRAILER_LINE_RE = re.compile(
    r"^\s*(?:(?:claude|codex|cursor|copilot|gemini|ai)-session\s*:|assisted-by\s*:.*(?:claude|anthropic|openai|codex|copilot|gemini|cursor)|(?:🤖\s*)?generated\s+(?:with|by)\s+(?:\[?\s*)?(?:claude|anthropic|openai|codex|chatgpt|copilot|gemini|cursor)\b)",
    re.IGNORECASE,
)


def check_ai_commit_trailers(commit_messages=()):
    """Reject AI Co-authored-by and session/attribution trailers in commits."""
    errors = []
    for msg in commit_messages:
        subject = next((ln.strip() for ln in msg.splitlines() if ln.strip()), "<empty>")
        for raw in msg.splitlines():
            line = raw.strip()
            if not line:
                continue
            lower = line.lower()
            if lower.startswith("co-authored-by:"):
                rest = line.split(":", 1)[1].strip()
                if AI_COAUTHOR_EMAIL_RE.search(rest) or AI_COAUTHOR_NAME_RE.search(rest):
                    errors.append(
                        f"commit message ({subject!r}): AI Co-authored-by trailer is not allowed ({line}). "
                        "Strip AI co-author and session trailers from commits before merging."
                    )
            elif AI_TRAILER_LINE_RE.search(line):
                errors.append(
                    f"commit message ({subject!r}): AI session/attribution trailer is not allowed ({line}). "
                    "Strip AI co-author and session trailers from commits before merging."
                )
    return errors


def git_commit_messages(repo, base, head):
    out = subprocess.run(
        ["git", "log", "--format=%B%x00", f"{base}..{head}"],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [chunk for chunk in out.split("\x00") if chunk.strip()]


def write_summary(errors):
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path or not errors:
        return
    lines = ["### Pull request gate failures", ""]
    lines.extend(f"- {err}" for err in errors)
    lines.append("")
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=pathlib.Path, default=REPO)
    parser.add_argument("--base", default=None, help="Base git revision (for example HEAD^1)")
    parser.add_argument("--head", default=None, help="Head git revision (for example HEAD)")
    parser.add_argument("--pr-title", default=None, help="Pull request title (defaults to $PR_TITLE)")
    parser.add_argument("--pr-body", default=None, help="Pull request body (defaults to $PR_BODY)")
    parser.add_argument(
        "--skip-issue-check",
        action="store_true",
        help="Skip the Fixes/Closes/Resolves #N -> tests/regressions.tsv check (label no-regression-needed)",
    )
    args = parser.parse_args(argv)

    if (args.base is None) != (args.head is None):
        parser.error("--base and --head must be given together")

    errors = check_silent_test_skips(args.repo)

    pr_title = args.pr_title if args.pr_title is not None else os.environ.get("PR_TITLE", "")
    pr_body = args.pr_body if args.pr_body is not None else os.environ.get("PR_BODY", "")
    commits = git_commit_messages(args.repo, args.base, args.head) if args.base is not None else ()
    if commits:
        errors.extend(check_ai_commit_trailers(commits))
    if not args.skip_issue_check and (args.base is not None or pr_title or pr_body):
        errors.extend(
            check_closing_issues(
                args.repo,
                commit_messages=commits,
                pr_title=pr_title,
                pr_body=pr_body,
            )
        )

    for err in errors:
        print(err)
    write_summary(errors)
    if errors:
        print(f"check-pr-gates: {len(errors)} problem(s) found")
        return 1
    print("check-pr-gates: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
