#!/usr/bin/env python3
"""Unit tests for scripts/ci/check-pr-gates.py and tests/lib/check-regressions.py.

    python3 -m unittest discover -s scripts/ci -p 'test_check_pr_gates.py'
"""
import importlib.util
import os
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent

_gates_spec = importlib.util.spec_from_file_location("check_pr_gates", HERE / "check-pr-gates.py")
gates = importlib.util.module_from_spec(_gates_spec)
_gates_spec.loader.exec_module(gates)

_reg_spec = importlib.util.spec_from_file_location("check_regressions", REPO / "tests/lib/check-regressions.py")
reg = importlib.util.module_from_spec(_reg_spec)
_reg_spec.loader.exec_module(reg)


class SilentSkipGateTests(unittest.TestCase):
    def test_flags_let_else_early_return_in_unit_test(self):
        src = """
        #[cfg(test)]
        mod tests {
            #[test]
            fn grows_when_configured() {
                let Ok(dev) = std::env::var("KIRI_TEST_EXT4_DEV") else {
                    return;
                };
                assert!(!dev.is_empty());
            }
        }
        """
        errs = gates.scan_rust_file(src, "crates/kiri-init/src/linux/disk.rs")
        self.assertEqual(len(errs), 1)
        self.assertIn("KIRI_TEST_EXT4_DEV", errs[0])
        self.assertIn("grows_when_configured", errs[0])

    def test_flags_const_alias_and_helper_wrapped_skip(self):
        src = """
        #[cfg(test)]
        mod tests {
            const OPT_IN: &str = "KIRI_TEST_NEED_LOOP";
            fn loop_dev() -> Option<String> {
                std::env::var(OPT_IN).ok()
            }
            #[test]
            fn mounts_loop() {
                let Some(d) = loop_dev() else { return };
                assert!(!d.is_empty());
            }
        }
        """
        errs = gates.scan_rust_file(src, "crates/kiri/src/loop_test.rs")
        self.assertEqual(len(errs), 1)
        self.assertIn("KIRI_TEST_NEED_LOOP", errs[0])

    def test_allows_child_process_reentry_in_same_file(self):
        src = """
        #[cfg(test)]
        mod tests {
            const CHILD: &str = "KIRI_TEST_UMASK_CHILD";
            #[test]
            fn runs_isolated_child() {
                if std::env::var_os(CHILD).is_some() {
                    return;
                }
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .env(CHILD, "1")
                    .status()
                    .unwrap();
                assert!(status.success());
            }
        }
        """
        self.assertEqual(gates.scan_rust_file(src, "crates/kiri/src/umask.rs"), [])

    def test_allows_split_parent_and_child_tests_in_same_file(self):
        src = """
        #[cfg(test)]
        mod kill_points {
            const CHILD: &str = "KIRI_TEST_STORE_CHILD";
            fn in_child() {
                let _ = std::process::Command::new("exe").env(CHILD, "/tmp/x").status();
            }
            #[test]
            fn child_entry() {
                let Some(_root) = std::env::var_os(CHILD) else { return };
            }
            #[test]
            fn parent_driver() {
                if std::env::var_os(CHILD).is_some() { return; }
                in_child();
            }
        }
        """
        self.assertEqual(gates.scan_rust_file(src, "crates/kiri-image/src/store.rs"), [])

    def test_ignored_test_allowed_and_cannot_excuse_unignored_skip(self):
        src = """
        #[cfg(test)]
        mod tests {
            #[test]
            #[ignore = "manual stress test"]
            fn manual_only() {
                let Some(_) = std::env::var_os("KIRI_TEST_MANUAL") else { return };
                let _ = std::process::Command::new("exe").env("KIRI_TEST_SNEAKY", "1");
            }
            #[test]
            fn unignored_sneaky_skip() {
                let Some(_) = std::env::var_os("KIRI_TEST_SNEAKY") else { return };
            }
        }
        """
        errs = gates.scan_rust_file(src, "crates/kiri/src/sneaky.rs")
        self.assertEqual(len(errs), 1)
        self.assertIn("KIRI_TEST_SNEAKY", errs[0])

    def test_comments_and_plain_strings_do_not_trigger(self):
        src = """
        #[cfg(test)]
        mod tests {
            // std::env::var("KIRI_TEST_COMMENT") else { return; }
            /* std::env::var("KIRI_TEST_BLOCK") */
            #[test]
            fn plain_assertion() {
                let msg = "KIRI_TEST_LITERAL_ONLY";
                if msg.is_empty() {
                    return;
                }
                assert_eq!(msg.len(), 22);
            }
        }
        """
        self.assertEqual(gates.scan_rust_file(src, "crates/kiri/src/clean.rs"), [])


class ClosingIssuesGateTests(unittest.TestCase):
    def test_extracts_github_closing_keywords_only(self):
        text = (
            "Fixes #101, closes: #202 and RESOLVED #303.\n"
            "Also (fix #404). External: Fixes docker/cli#999, prefix #888, unfixed #777.\n"
            "<!-- Fixes #666 in template comment -->"
        )
        self.assertEqual(gates.extract_closing_issues(text), ["#101", "#202", "#303", "#404"])

    def test_enforces_regressions_tsv_coverage_and_skip_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tests").mkdir()
            (root / "crates/demo/src").mkdir(parents=True)
            (root / "tests/regressions.tsv").write_text(
                "# header\ncrates/demo/src/lib.rs::guards_101\t#101\twhat broke\n",
                encoding="utf-8",
            )
            (root / "crates/demo/src/lib.rs").write_text(
                "#[test]\nfn guards_101() { assert_eq!(1, 1); }\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "Initial commit"], cwd=root, check=True)

            (root / "crates/demo/src/lib.rs").write_text(
                "#[test]\nfn guards_101() { assert_eq!(2, 2); }\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "Engine: fix #101 and closes #202"], cwd=root, check=True)

            # Missing #202 in commit message and #303 in PR body -> fails.
            rc = gates.main(
                [
                    "--repo",
                    str(root),
                    "--base",
                    "HEAD^1",
                    "--head",
                    "HEAD",
                    "--pr-title",
                    "Engine: repair",
                    "--pr-body",
                    "Resolves #303",
                ]
            )
            self.assertEqual(rc, 1)

            # With --skip-issue-check (no-regression-needed label) -> passes.
            rc_skip = gates.main(
                [
                    "--repo",
                    str(root),
                    "--base",
                    "HEAD^1",
                    "--head",
                    "HEAD",
                    "--pr-body",
                    "Resolves #303",
                    "--skip-issue-check",
                ]
            )
            self.assertEqual(rc_skip, 0)

            # Once #202 and #303 are recorded in tests/regressions.tsv -> passes without skip flag.
            (root / "tests/regressions.tsv").write_text(
                "# header\n"
                "crates/demo/src/lib.rs::guards_101\t#101\tfirst\n"
                "crates/demo/src/lib.rs::guards_202\t#202\tsecond\n"
                "crates/demo/src/lib.rs::guards_303\t#303\tthird\n",
                encoding="utf-8",
            )
            rc_ok = gates.main(
                [
                    "--repo",
                    str(root),
                    "--base",
                    "HEAD^1",
                    "--head",
                    "HEAD",
                    "--pr-body",
                    "Resolves #303",
                ]
            )
            self.assertEqual(rc_ok, 0)

    def test_rejects_ai_coauthor_and_session_trailers_even_with_skip_issue_check(self):
        bad_msgs = [
            "Fix bug\n\nCo-authored-by: Claude Opus 5.5 <noreply@anthropic.com>\n",
            "Fix bug\n\nCo-authored-by: Claude <noreply@anthropic.com>\n",
            "Fix bug\n\nClaude-Session: https://claude.ai/code/session_123\n",
            "Fix bug\n\nCo-authored-by: Codex <noreply@openai.com>\n",
            "Fix bug\n\nCo-authored-by: GitHub Copilot <copilot@github.com>\n",
            "Fix bug\n\nCo-authored-by: Gemini 4 Neon <gemini@google.com>\n",
            "Fix bug\n\nGenerated with [Claude Code](https://claude.ai/code)\n",
        ]
        for msg in bad_msgs:
            errs = gates.check_ai_commit_trailers([msg])
            self.assertEqual(len(errs), 1, f"expected rejection for {msg!r}, got {errs}")

        # Human co-authors (including a human named Jean-Claude) remain allowed.
        good_msgs = [
            "Fix bug\n\nCo-authored-by: Jane Doe <jane@example.com>\n",
            "Fix bug\n\nCo-authored-by: Jean-Claude Dupont <jc@example.com>\n",
            "Fix bug\n\nMentions Claude in normal prose without a trailer.\n",
        ]
        self.assertEqual(gates.check_ai_commit_trailers(good_msgs), [])


class CheckRegressionsTableTests(unittest.TestCase):
    def test_real_repository_regressions_table_is_clean(self):
        rows, errors = reg.check_table(REPO)
        self.assertGreater(rows, 400)
        self.assertEqual(errors, [])

    def test_rejects_unexecuted_and_bare_paths_and_accepts_valid_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for d in ("tests/ui", "scripts", "crates/kiri/src", "guest/kernel/patches"):
                (root / d).mkdir(parents=True)
            (root / "scripts/ui-test.py").write_text("# runner\n", encoding="utf-8")
            (root / "tests/e2e.sh").write_text('#!/bin/bash\nt valid-shell-check "ok"\n', encoding="utf-8")
            (root / "tests/disk-grow.py").write_text("print('standalone')\n", encoding="utf-8")
            (root / "tests/ui/fixture.js").write_text("// helper\n", encoding="utf-8")
            (root / "tests/ui/good.js").write_text('report(["PASS ok"]);\n', encoding="utf-8")
            (root / "tests/ui/noreport.js").write_text("console.log('nothing');\n", encoding="utf-8")
            (root / "guest/kernel/patches/0001-fix.patch").write_text("diff --git a/x b/x\n", encoding="utf-8")
            (root / "crates/kiri/src/lib.rs").write_text(
                """
                // #[test]
                // fn commented_out() {}
                #[test]
                fn real_unit_test() {}
                #[test]
                #[ignore = "manual"]
                fn ignored_unit_test() {}
                """,
                encoding="utf-8",
            )
            table = root / "tests/regressions.tsv"
            table.write_text(
                "\n".join(
                    [
                        "valid-shell-check\t#1\tshell check",
                        "tests/ui/good.js\t#2\tui check",
                        "crates/kiri/src/lib.rs::real_unit_test\t#3\trust check",
                        "guest/kernel/patches/0001-fix.patch\t#4\tkernel patch",
                        "crates/kiri/src/lib.rs\t#5\tbare rust file",
                        "tests/disk-grow.py\t#6\tstandalone python script",
                        "crates/kiri/src/lib.rs::missing_fn\t#7\tmissing fn",
                        "crates/kiri/src/lib.rs::ignored_unit_test\t#8\tignored fn",
                        "crates/kiri/src/lib.rs::commented_out\t#9\tcommented fn",
                        "tests/ui/fixture.js\t#10\tfixture not a test",
                        "tests/ui/noreport.js\t#11\tui without report",
                        "valid-shell-check\t#12\tduplicate check",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            rows, errors = reg.check_table(root, table)
            self.assertEqual(rows, 12)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 8, joined)
            self.assertIn("bare Rust file crates/kiri/src/lib.rs is not allowed", joined)
            self.assertIn("tests/disk-grow.py is not an executed CI check", joined)
            self.assertIn("no #[test] fn missing_fn", joined)
            self.assertIn("ignored_unit_test in crates/kiri/src/lib.rs is marked #[ignore]", joined)
            self.assertIn("no #[test] fn commented_out", joined)
            self.assertIn("tests/ui/fixture.js is not discovered by scripts/ui-test.py", joined)
            self.assertIn("tests/ui/noreport.js never calls report()", joined)
            self.assertIn("valid-shell-check is listed twice", joined)


if __name__ == "__main__":
    unittest.main()
