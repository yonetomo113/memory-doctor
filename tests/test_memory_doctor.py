import contextlib
import copy
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from datetime import date, datetime
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).resolve().parents[1] / "memory_doctor.py"
SPEC = importlib.util.spec_from_file_location("memory_doctor", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
memory_doctor = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = memory_doctor
SPEC.loader.exec_module(memory_doctor)


MEMORY_TEXT = """# MEMORY.md

## 現在の問題（2026-10-01 時点）
1. 直接予約の料金取り込み：2026-10-02 に失敗が続いている。詳細な経緯と検証結果をここへ長く書く。追加の説明を重ねて、移出候補になるだけの分量を確保する。同じ問題の背景、関係者、試した方法、失敗した方法、残っている確認事項をすべて記録する。
2. 古い未解決事項：2026-10-03 の記録だけを根拠に残っている。追加の説明を重ねて、移出候補になるだけの分量を確保する。背景、経緯、確認済みの事実、未確認の点、次に確認すべき一次記録、関係するファイルの場所をすべて記録する。

## 解決済み
- 直接予約の料金取り込み：2026-10-04 に成功記録を確認した。

## 期限
- 2026-10-05：終了した締切
- 2026-12-15〜18：まだ先の予定
- 2027-01-25：将来の判定日
"""

STRUCTURE_TEXT = """# MEMORY.md

## 事業
- 表を含む項目：次の表が根拠です。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、表とあわせて1つの項目として扱われることを確認するための文章をここに書きます。
  | 項目 | 値 |
  |---|---|
  | 料金 | 59,800 |
  | 部屋 | 8 |
- コードを含む項目：次のコードが根拠です。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、コードとあわせて1つの項目として扱われることを確認するための文章をここに書きます。
```
# 見出し風のコメント
- 項目風の行
```
  コードのあとの説明文です。
- 入れ子の項目：親の説明を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、子とあわせて1つの項目として扱われることを確認するための文章をここに書きます。
  - 子の項目1
  - 子の項目2

## 期限
- 2027-01-25：将来の判定日
"""

EXCLUSION_TEXT = """# MEMORY.md

## 絶対ルール
- 大きなルール項目：このセクションは保護対象です。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、保護セクションの項目は予算超過でも移出されないことを確認するための文章をここに書きます。

## 事業
- 条件つき項目：通常はそのまま進める。ただし在庫がわずかな場合は止める。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、条件の語を含む項目が候補から外れることを確認するための文章をここに書きます。
- 保持マーカー項目：この項目は保持マーカー付きです。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、マーカー付き項目が候補から外れることを確認するための文章をここに書きます。<!-- memory-doctor:keep -->
- 通常の項目：この項目は移出できます。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、この項目だけが候補に残ることを確認するための文章をここに書きます。背景と経緯と確認事項をすべて記録します。
"""

TODAY = date(2026, 12, 9)
NOW = datetime(2026, 12, 9, 10, 30, 0)


class MemoryDoctorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.memory_path = self.root / "MEMORY.md"
        self.memory_path.write_text(MEMORY_TEXT, encoding="utf-8")
        (self.root / "memory").mkdir()
        (self.root / "memory" / "2026-10-01.md").write_bytes(b"x" * 2048)
        (self.root / "people").mkdir()
        (self.root / "people" / "INDEX.md").write_text("people", encoding="utf-8")
        (self.root / "groups").mkdir()
        (self.root / "groups" / "INDEX.md").write_text("groups", encoding="utf-8")
        (self.root / "overflow").mkdir()

        self.config = {
            "files": [
                # v7: the reference line carries two full hashes
                # (raw + normalized), so it is longer than the v6
                # form; the fixture budget is calibrated so that
                # moving both candidate items lands within budget.
                {"name": "MEMORY.md", "path": "MEMORY.md", "budget_bytes": 850},
                {"name": "people INDEX", "path": "people/INDEX.md", "budget_bytes": 100},
                {"name": "groups INDEX", "path": "groups/INDEX.md", "budget_bytes": 100},
            ],
            "daily_logs": {"directory": "memory", "glob": "*.md", "warning_bytes": 1000},
            "memory_file": "MEMORY.md",
            "overflow_directory": "overflow",
            "stale": {
                "current_problems_heading": "現在の問題",
                "resolved_heading": "解決済み",
                "deadlines_heading": "期限",
                "section_max_age_days": 30,
                "item_max_age_days": 30,
                "similarity_threshold": 0.70,
            },
            "overflow_plan": {
                "output": "plan.json",
                "target_file_pattern": "memory_detail_{date}.md",
                "minimum_item_bytes": 100,
                "protected_sections": ["解決済み"],
                "exclude_keywords": list(memory_doctor.DEFAULT_EXCLUDE_KEYWORDS),
                "keep_marker": memory_doctor.DEFAULT_KEEP_MARKER,
            },
        }
        self.config_path = self.root / "config.json"
        self.config_path.write_text(
            json.dumps(self.config, ensure_ascii=False), encoding="utf-8"
        )
        self.detail_path = self.root / "overflow" / "memory_detail_2026-12-09.md"

    def tearDown(self):
        self.temp_dir.cleanup()

    # -- helpers ---------------------------------------------------------
    def make_plan(self, config=None, text=None):
        plan_text, plan = memory_doctor.build_overflow_plan(
            text if text is not None else self.memory_path.read_text(encoding="utf-8"),
            config if config is not None else self.config,
            self.root,
            TODAY,
        )
        plan_path = self.root / "plan.json"
        plan_path.write_text(plan_text, encoding="utf-8")
        return plan_path, plan

    def apply_cli(self, plan_path, *extra):
        return memory_doctor.main(
            ["--config", str(self.config_path), "--today", "2026-12-09",
             "apply", "--plan", str(plan_path), *extra]
        )

    def patch_memory_replace_failure(self):
        """Simulate a failure of the memory file's atomic replacement
        only (other atomic writes, such as the moves record, still
        succeed)."""
        original = memory_doctor.atomic_write_bytes

        def flaky(path, data):
            if Path(path) == self.memory_path:
                raise OSError("disk full")
            return original(path, data)

        return mock.patch.object(
            memory_doctor, "atomic_write_bytes", side_effect=flaky
        )

    def backups(self):
        return list(self.root.glob("*.bak-*"))

    def repair_yes(self, **kwargs):
        """Run repair with --yes the v8 way: a dry run writes the
        plan, then the plan is executed.  Since v8, repair
        operations that remove detail blocks (duplicate removal,
        unapplied cleanup, orphan purge/archive) require a plan;
        only record completion may still run without one."""
        plan_path = self.root / "repair-plan-auto.json"
        memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            output_path=plan_path, **kwargs
        )
        return memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW,
            plan_path=plan_path, **kwargs
        )

    # -- check -----------------------------------------------------------
    def test_check_flags_memory_and_daily_log(self):
        results = memory_doctor.run_check(self.config, self.root)
        by_name = {result.name: result for result in results}
        self.assertEqual(by_name["MEMORY.md"].status, "OVER")
        self.assertEqual(by_name["daily log 2026-10-01.md"].status, "WARN")
        self.assertEqual(memory_doctor.check_exit_code(results), 1)

    def test_check_reports_overflow_stats(self):
        results = memory_doctor.run_check(self.config, self.root)
        stats = [r for r in results if r.name.startswith("overflow detail files")]
        self.assertEqual(len(stats), 1)
        self.assertEqual(stats[0].size_bytes, 0)
        self.detail_path.write_text("detail", encoding="utf-8")
        results = memory_doctor.run_check(self.config, self.root)
        stats = [r for r in results if r.name.startswith("overflow detail files")]
        self.assertEqual(stats[0].size_bytes, 6)
        self.assertIn("(1 files)", stats[0].name)

    # -- dates / stale -----------------------------------------------------
    def test_extract_dates_does_not_truncate_two_digit_day(self):
        self.assertEqual(
            memory_doctor.extract_dates("2026-12-14 23:59 締切"),
            [date(2026, 12, 14)],
        )
        self.assertEqual(
            memory_doctor.extract_dates("2026-12-15〜18 の予定"),
            [date(2026, 12, 15), date(2026, 12, 18)],
        )
        self.assertEqual(
            memory_doctor.extract_dates("2026年12月14日 締切"),
            [date(2026, 12, 14)],
        )

    def test_stale_finds_section_deadline_and_resolved_duplicate(self):
        candidates, warnings = memory_doctor.run_stale(MEMORY_TEXT, self.config, TODAY)
        self.assertEqual(warnings, [])
        reasons = "\n".join(candidate.reason for candidate in candidates)
        # v1.1: stale reasons are English, like the rest of the
        # tool's output (they were Japanese until 1.0.0).
        self.assertIn("current-problems section's reference date", reasons)
        self.assertIn("deadlines section", reasons)
        self.assertIn("has passed", reasons)
        self.assertIn("resolved section", reasons)

    def test_stale_warns_when_section_missing(self):
        text = "# MEMORY.md\n\n## 現在の問題（2026-12-01 時点）\n- 何か問題\n"
        _candidates, warnings = memory_doctor.run_stale(text, self.config, TODAY)
        joined = "\n".join(warnings)
        self.assertIn("期限", joined)
        self.assertIn("解決済み", joined)

    def test_stale_muse_preset_matches_standard_layout(self):
        # The standard Muse memory layout (Facts / Preferences /
        # Commitments) has none of the built-in default headings, so
        # without the preset stale finds nothing there.
        text = (
            "# MEMORY.md\n\n"
            "## Facts (as of 2026-10-01)\n"
            "- The import pipeline runs on the second server.\n\n"
            "## Preferences\n"
            "- Concise reports.\n\n"
            "## Commitments\n"
            "- 2026-10-05: renew the hosting contract\n"
            "- 2027-01-25: future review date\n"
        )
        config = {
            "stale": {
                "preset": "muse",
                "section_max_age_days": 30,
                "item_max_age_days": 30,
                "similarity_threshold": 0.70,
            }
        }
        candidates, warnings = memory_doctor.run_stale(text, config, TODAY)
        reasons = "\n".join(candidate.reason for candidate in candidates)
        self.assertIn("current-problems section's reference date", reasons)
        self.assertIn("deadlines section", reasons)
        self.assertIn("has passed", reasons)
        # Facts and Commitments were found; only the resolved role
        # has no counterpart in this layout and warns.
        self.assertEqual(len(warnings), 1)
        self.assertIn("Resolved", warnings[0])

    def test_stale_preset_keeps_configured_headings_working(self):
        config = copy.deepcopy(self.config)
        config["stale"]["preset"] = "muse"
        candidates, warnings = memory_doctor.run_stale(
            MEMORY_TEXT, config, TODAY
        )
        baseline, baseline_warnings = memory_doctor.run_stale(
            MEMORY_TEXT, self.config, TODAY
        )
        self.assertEqual(warnings, baseline_warnings)
        self.assertEqual(len(candidates), len(baseline))

    def test_stale_unknown_preset_is_rejected(self):
        config = {"stale": {"preset": "no-such-preset"}}
        with self.assertRaises(ValueError):
            memory_doctor.run_stale(MEMORY_TEXT, config, TODAY)

    def test_stale_heading_list_and_empty_list(self):
        config = copy.deepcopy(self.config)
        # A list is tried in order; the missing first name is fine.
        config["stale"]["current_problems_heading"] = ["存在しない見出し", "現在の問題"]
        candidates, warnings = memory_doctor.run_stale(
            MEMORY_TEXT, config, TODAY
        )
        self.assertEqual(warnings, [])
        self.assertTrue(candidates)
        # An empty list disables the role's checks without a warning.
        config["stale"] = {
            "current_problems_heading": [],
            "resolved_heading": [],
            "deadlines_heading": [],
        }
        candidates, warnings = memory_doctor.run_stale(
            MEMORY_TEXT, config, TODAY
        )
        self.assertEqual(candidates, [])
        self.assertEqual(warnings, [])

    # -- plan --------------------------------------------------------------
    def test_plan_is_json_bound_to_hash_and_does_not_modify(self):
        before = self.memory_path.read_bytes()
        plan_text, plan = memory_doctor.build_overflow_plan(
            MEMORY_TEXT, self.config, self.root, TODAY
        )
        parsed = json.loads(plan_text)
        self.assertEqual(parsed["memory_sha256"], memory_doctor.sha256_hex(before))
        self.assertEqual(len(parsed["items"]), 2)
        for entry in parsed["items"]:
            self.assertTrue(entry["id"].startswith("ovf-"))
            self.assertEqual(len(entry["item_sha256"]), 64)
        self.assertEqual(parsed["detail_file"], str(self.detail_path))
        self.assertEqual(self.memory_path.read_bytes(), before)
        # No machine-generated summary anywhere in the plan.
        self.assertNotIn("summary", plan_text)

    def test_plan_cli_writes_json_file(self):
        before = self.memory_path.read_bytes()
        output = self.root / "generated-plan.json"
        exit_code = memory_doctor.main(
            ["--config", str(self.config_path), "--today", "2026-12-09",
             "overflow-plan", "--output", str(output)]
        )
        self.assertEqual(exit_code, 0)
        plan = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(plan["tool"], "memory-doctor")
        self.assertEqual(self.memory_path.read_bytes(), before)

    def test_plan_rejects_traversal_target_pattern(self):
        config = copy.deepcopy(self.config)
        config["overflow_plan"]["target_file_pattern"] = "../evil_{date}.md"
        with self.assertRaises(ValueError):
            memory_doctor.build_overflow_plan(MEMORY_TEXT, config, self.root, TODAY)

    # -- apply: dry run ------------------------------------------------------
    def test_apply_dry_run_writes_nothing(self):
        plan_path, _plan = self.make_plan()
        before = self.memory_path.read_bytes()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=False, now=NOW)
        self.assertEqual(report.status, "dry-run")
        self.assertEqual(len(report.planned), 2)
        self.assertEqual(report.applied, [])
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertEqual(self.backups(), [])
        self.assertFalse(self.detail_path.exists())
        self.assertFalse((self.root / ".memory-doctor.lock").exists())

    # -- apply: success path (T-08 / T-09) -----------------------------------
    def test_apply_moves_items_with_backup_and_detail(self):
        plan_path, plan = self.make_plan()
        original_bytes = self.memory_path.read_bytes()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)

        self.assertEqual(report.status, "success")
        self.assertEqual(len(report.applied), 2)
        self.assertEqual(report.skipped, [])

        # Backup holds the exact original bytes.
        self.assertIsNotNone(report.backup_path)
        backup_path = Path(report.backup_path)
        self.assertTrue(backup_path.is_file())
        self.assertIn(".bak-20261209-103000", backup_path.name)
        self.assertEqual(backup_path.read_bytes(), original_bytes)
        # A moves sidecar was written for restore.
        self.assertTrue(Path(str(backup_path) + ".moves.json").is_file())

        # Detail file holds the full text of every moved item, with IDs.
        detail_text = self.detail_path.read_text(encoding="utf-8")
        self.assertIn("直接予約の料金取り込み：2026-10-02 に失敗が続いている", detail_text)
        self.assertIn("同じ問題の背景、関係者、試した方法", detail_text)
        for entry in plan["items"]:
            self.assertIn(f"memory-doctor-id: {entry['id']}", detail_text)

        # Main file holds title + fixed reference only (no summary text).
        new_text = self.memory_path.read_text(encoding="utf-8")
        self.assertIn("- 直接予約の料金取り込み（詳細:", new_text)
        self.assertIn("memory-doctor-ref:", new_text)
        self.assertNotIn("同じ問題の背景、関係者、試した方法", new_text)
        self.assertNotIn("失敗が続いている。詳細な経緯", new_text)

        # T-09: the reference in the body resolves to a real file that
        # holds the full text.
        for entry in plan["items"]:
            self.assertIn(entry["id"], new_text)
        self.assertTrue(Path(plan["detail_file"]).is_file())

        # Size went down; post-apply check is within budget and the
        # reference integrity check passes.
        self.assertLess(report.size_after, report.size_before)
        self.assertLessEqual(report.size_after, report.budget)
        by_name = {r.name: r for r in report.check_results}
        self.assertEqual(by_name["MEMORY.md"].status, "OK")
        ref_results = [r for r in report.check_results if r.name.startswith("references")]
        self.assertEqual(len(ref_results), 1)
        self.assertEqual(ref_results[0].status, "OK")
        self.assertFalse((self.root / ".memory-doctor.lock").exists())

    def test_check_detects_broken_reference(self):
        plan_path, _plan = self.make_plan()
        memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 壊れた参照 <!-- memory-doctor-ref: ovf-000000000000 -->\n")
        results = memory_doctor.run_check(self.config, self.root)
        ref_results = [r for r in results if r.name.startswith("references")]
        self.assertEqual(ref_results[0].status, "BROKEN")
        self.assertEqual(
            memory_doctor.check_exit_code(results), memory_doctor.EXIT_INTEGRITY
        )

    # -- apply: failure modes --------------------------------------------------
    def test_apply_aborts_when_backup_fails(self):  # T-01
        config = copy.deepcopy(self.config)
        blocker = self.root / "blocker"
        blocker.write_text("not a directory", encoding="utf-8")
        config["apply"] = {"backup_directory": "blocker"}
        self.config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        plan_path, _plan = self.make_plan(config=config)
        before = self.memory_path.read_bytes()
        with self.assertRaises(OSError):
            memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertFalse(self.detail_path.exists())
        self.assertEqual(self.backups(), [])

    def test_apply_aborts_when_detail_append_fails(self):  # T-02
        config = copy.deepcopy(self.config)
        blocker = self.root / "blocker"
        blocker.write_text("not a directory", encoding="utf-8")
        config["overflow_directory"] = "blocker/overflow"
        plan_path, _plan = self.make_plan(config=config)
        before = self.memory_path.read_bytes()
        with self.assertRaises(OSError):
            memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)

    def test_apply_aborts_when_file_changed_after_plan(self):  # T-04
        plan_path, _plan = self.make_plan()
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 後から足した行\n")
        changed = self.memory_path.read_bytes()
        exit_code = self.apply_cli(plan_path, "--yes")
        self.assertEqual(exit_code, memory_doctor.EXIT_ABORTED)
        self.assertEqual(self.memory_path.read_bytes(), changed)
        self.assertFalse(self.detail_path.exists())
        self.assertEqual(self.backups(), [])

    def test_apply_same_plan_twice_no_double_move(self):  # T-05
        plan_path, plan = self.make_plan()
        self.assertEqual(self.apply_cli(plan_path, "--yes"), 0)
        detail_after_first = self.detail_path.read_text(encoding="utf-8")
        # Second run: the file hash no longer matches the plan -> abort.
        self.assertEqual(self.apply_cli(plan_path, "--yes"), memory_doctor.EXIT_ABORTED)
        self.assertEqual(self.detail_path.read_text(encoding="utf-8"), detail_after_first)
        for entry in plan["items"]:
            self.assertEqual(detail_after_first.count(f"memory-doctor-id: {entry['id']}"), 1)

    def test_apply_rerun_after_crash_between_detail_and_body(self):  # T-03
        plan_path, plan = self.make_plan()
        text = self.memory_path.read_text(encoding="utf-8")
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        targets = [items[entry["id"]] for entry in plan["items"]]
        # Simulate a crash after the detail append but before the body
        # replacement: the detail file already holds the items.
        memory_doctor.append_to_detail(self.detail_path, self.memory_path, targets, TODAY, NOW)
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(report.status, "success")
        detail_text = self.detail_path.read_text(encoding="utf-8")
        for entry in plan["items"]:
            self.assertEqual(detail_text.count(f"memory-doctor-id: {entry['id']}"), 1)
        self.assertNotIn("同じ問題の背景、関係者、試した方法", self.memory_path.read_text(encoding="utf-8"))

    def test_apply_refuses_symlink_memory_file(self):  # T-06
        real = self.root / "REAL.md"
        real.write_text(MEMORY_TEXT, encoding="utf-8")
        self.memory_path.unlink()
        self.memory_path.symlink_to(real)
        plan_path, _plan = self.make_plan()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(real.read_text(encoding="utf-8"), MEMORY_TEXT)
        self.assertFalse(self.detail_path.exists())

    def test_apply_blocked_by_existing_lock(self):
        plan_path, _plan = self.make_plan()
        (self.root / ".memory-doctor.lock").write_text("pid 1\n", encoding="utf-8")
        before = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)

    def test_apply_partial_failure_when_replace_fails(self):
        plan_path, _plan = self.make_plan()
        before = self.memory_path.read_bytes()
        with self.patch_memory_replace_failure():
            with self.assertRaises(memory_doctor.PartialApplyError) as caught:
                memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
            exit_code = memory_doctor.EXIT_PARTIAL_FAILURE
        self.assertEqual(exit_code, 4)
        self.assertEqual(caught.exception.report.status, "partial_failure")
        # Memory untouched; detail holds the text so a re-run is safe.
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertIn("同じ問題の背景、関係者、試した方法", self.detail_path.read_text(encoding="utf-8"))
        # And the re-run (without the fault) succeeds without duplication.
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(report.status, "success")
        detail_text = self.detail_path.read_text(encoding="utf-8")
        self.assertEqual(detail_text.count("同じ問題の背景、関係者、試した方法"), 1)

    def test_apply_within_budget_is_noop(self):
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100000
        self.config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        plan_path, plan = self.make_plan(config=config)
        self.assertEqual(plan["items"], [])
        report = memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(report.status, "nothing_to_do")
        self.assertIsNone(report.backup_path)
        self.assertEqual(self.backups(), [])
        self.assertFalse(self.detail_path.exists())

    # -- apply: CLI / JSON status distinction (T-12) ---------------------------
    def test_cli_apply_json_statuses(self):
        plan_path, _plan = self.make_plan()
        # Dry-run via CLI (no --yes): exit 0, nothing written.
        import io, contextlib
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = memory_doctor.main(
                ["--config", str(self.config_path), "--today", "2026-12-09",
                 "apply", "--plan", str(plan_path), "--json"]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buffer.getvalue())["status"], "dry-run")
        self.assertFalse(self.detail_path.exists())

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = self.apply_cli(plan_path, "--yes", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buffer.getvalue())["status"], "success")

        # Aborted case is distinguishable in JSON too.
        plan_path2, _ = self.make_plan()
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 変更\n")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = self.apply_cli(plan_path2, "--yes", "--json")
        self.assertEqual(code, memory_doctor.EXIT_ABORTED)
        self.assertEqual(json.loads(buffer.getvalue())["status"], "aborted")

    # -- exclusions --------------------------------------------------------------
    def test_protected_section_never_moved(self):  # T-11
        self.memory_path.write_text(EXCLUSION_TEXT, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100  # far over budget
        config["overflow_plan"]["protected_sections"] = ["絶対ルール"]
        comp = memory_doctor.compute_overflow(EXCLUSION_TEXT, config, self.root, TODAY)
        selected_sections = {c.section for c in comp.selected}
        self.assertNotIn("絶対ルール", selected_sections)
        reasons = {e.section: e.reason for e in comp.excluded}
        self.assertEqual(reasons.get("絶対ルール"), "protected section")

    def test_excluded_keywords_and_keep_marker(self):
        self.memory_path.write_text(EXCLUSION_TEXT, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = ["絶対ルール"]
        comp = memory_doctor.compute_overflow(EXCLUSION_TEXT, config, self.root, TODAY)
        selected_titles = {c.title for c in comp.selected}
        self.assertEqual(selected_titles, {"通常の項目"})
        reasons = "\n".join(e.reason for e in comp.excluded)
        self.assertIn("ただし", reasons)
        self.assertIn("keep marker", reasons)

    # -- structure preservation (T-07) --------------------------------------------
    def test_apply_preserves_tables_code_and_nesting(self):
        self.memory_path.write_text(STRUCTURE_TEXT, encoding="utf-8")
        config = copy.deepcopy(self.config)
        # Calibrated for the v7 reference format (two full hashes):
        # moving all three items lands at 902 bytes.
        config["files"][0]["budget_bytes"] = 905
        config["overflow_plan"]["protected_sections"] = ["期限"]
        self.config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        plan_path, plan = self.make_plan(config=config, text=STRUCTURE_TEXT)
        self.assertEqual(len(plan["items"]), 3)
        report = memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(report.status, "success")

        detail_text = self.detail_path.read_text(encoding="utf-8")
        # Table moved whole.
        self.assertIn("| 料金 | 59,800 |", detail_text)
        # Code fence moved whole, including lines that look like items.
        self.assertIn("# 見出し風のコメント", detail_text)
        self.assertIn("- 項目風の行", detail_text)
        # Nested children moved with the parent.
        self.assertIn("- 子の項目1", detail_text)
        self.assertIn("- 子の項目2", detail_text)

        new_text = self.memory_path.read_text(encoding="utf-8")
        self.assertNotIn("子の項目1", new_text)
        self.assertNotIn("項目風の行", new_text)
        # The remaining file still parses: the deadline section survives
        # and the fenced "# ..." line never became a section.
        sections = memory_doctor.parse_sections(new_text)
        titles = [section.title for section in sections]
        self.assertIn("期限", titles)
        self.assertNotIn("見出し風のコメント", titles)

    def test_unbalanced_fence_item_is_excluded_with_warning(self):
        text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 壊れた項目：コードフェンスが閉じていません。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、解析できない構造が候補から外れることを確認するための文章をここに書きます。\n"
            "```\n  閉じないコード\n"
        )
        comp = memory_doctor.compute_overflow(text, self.config, self.root, TODAY)
        self.assertEqual(comp.selected, [])
        self.assertTrue(any("unparseable" in e.reason for e in comp.excluded))
        self.assertTrue(comp.warnings)

    # -- restore (T-10) --------------------------------------------------------------
    def test_restore_roundtrip(self):
        # Restore with --yes: the memory file goes back, and the
        # detail file is left exactly as it was (cleaning is opt-in).
        plan_path, plan = self.make_plan()
        original_bytes = self.memory_path.read_bytes()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        backup_path = Path(report.backup_path)
        detail_before = self.detail_path.read_bytes()

        restore = memory_doctor.run_restore(self.config, self.root, backup_path, now=datetime(2026, 12, 9, 11, 0, 0), yes=True)
        self.assertEqual(restore.status, "restored")
        self.assertEqual(self.memory_path.read_bytes(), original_bytes)
        self.assertEqual(restore.removed_item_ids, [])
        self.assertEqual(self.detail_path.read_bytes(), detail_before)
        self.assertIsNotNone(restore.pre_restore_backup_path)
        self.assertTrue(Path(restore.pre_restore_backup_path).is_file())

    def test_restore_clean_details_removes_blocks(self):
        plan_path, plan = self.make_plan()
        original_bytes = self.memory_path.read_bytes()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        backup_path = Path(report.backup_path)

        restore = memory_doctor.run_restore(
            self.config, self.root, backup_path,
            now=datetime(2026, 12, 9, 11, 0, 0), clean_details=True, yes=True,
        )
        self.assertEqual(restore.status, "restored")
        self.assertEqual(self.memory_path.read_bytes(), original_bytes)
        self.assertEqual(
            sorted(restore.removed_item_ids),
            sorted(entry["id"] for entry in plan["items"]),
        )
        detail_text = self.detail_path.read_text(encoding="utf-8")
        for entry in plan["items"]:
            self.assertNotIn(f"memory-doctor-id: {entry['id']}", detail_text)
        # The detail file was backed up before cleaning.  v8 fixes
        # the snapshot name: "<detail file name>.pre-clean-<time>"
        # in the backup directory.
        self.assertTrue(
            list(self.root.glob("memory_detail_*.pre-clean-*"))
        )

    def test_restore_refused_after_post_apply_edit(self):
        plan_path, _plan = self.make_plan()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        backup_path = Path(report.backup_path)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 後から足した新しい決定\n")
        edited = self.memory_path.read_bytes()

        with self.assertRaises(memory_doctor.RestoreConflictError):
            memory_doctor.run_restore(self.config, self.root, backup_path, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), edited)

        # The CLI maps the refusal to its own exit code.
        exit_code = memory_doctor.main(
            ["--config", str(self.config_path), "restore",
             "--backup", str(backup_path)]
        )
        self.assertEqual(exit_code, memory_doctor.EXIT_CONFLICT)
        self.assertEqual(self.memory_path.read_bytes(), edited)

        # --force together with --yes restores anyway -- since
        # v8.1 only with --confirm-diff naming the digest the dry
        # run displayed.
        dry = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, force=True
        )
        self.assertIsNotNone(dry.diff_digest)
        restore = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, force=True,
            yes=True, confirm_diff=dry.diff_digest,
        )
        self.assertEqual(restore.status, "restored")
        self.assertTrue(restore.forced)
        self.assertNotEqual(self.memory_path.read_bytes(), edited)

    def test_restore_without_sidecar_refused_unless_forced(self):
        # v5: a backup with no moves record cannot be verified, so
        # restore stops with a conflict (exit code 5) by default;
        # --force (with --yes, see v6) is the explicit rescue path and
        # reports a diff summary of what was overwritten.
        original_bytes = self.memory_path.read_bytes()
        backup = self.root / "MEMORY.md.bak-manual"
        backup.write_bytes(original_bytes)
        self.memory_path.write_text("# MEMORY.md\n\n## 事業\n- 別の内容\n", encoding="utf-8")
        changed = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.RestoreConflictError):
            memory_doctor.run_restore(self.config, self.root, backup, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), changed)
        exit_code = memory_doctor.main(
            ["--config", str(self.config_path), "restore",
             "--backup", str(backup)]
        )
        self.assertEqual(exit_code, memory_doctor.EXIT_CONFLICT)
        self.assertEqual(self.memory_path.read_bytes(), changed)

        dry = memory_doctor.run_restore(
            self.config, self.root, backup, now=NOW, force=True
        )
        restore = memory_doctor.run_restore(
            self.config, self.root, backup, now=NOW, force=True,
            yes=True, confirm_diff=dry.diff_digest,
        )
        self.assertEqual(restore.status, "restored")
        self.assertEqual(self.memory_path.read_bytes(), original_bytes)
        self.assertIsNotNone(restore.diff_summary)
        self.assertIn("事業", restore.diff_summary["sections_only_in_current"])
        self.assertTrue(any("sidecar" in w or "moves record" in w for w in restore.warnings))

    # -- v4: identity, revalidation, integrity -----------------------------------
    def test_identical_items_get_distinct_ids(self):
        text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 同じ文面の項目：まったく同じ文章をここに書きます。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、同じ文面でも別の項目として扱われることを確認するための文章をここに書きます。\n\n"
            "## 事業メモ\n"
            "- 同じ文面の項目：まったく同じ文章をここに書きます。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、同じ文面でも別の項目として扱われることを確認するための文章をここに書きます。\n"
        )
        items = memory_doctor.all_items(memory_doctor.parse_sections(text))
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].text, items[1].text)
        self.assertEqual(items[0].content_hash, items[1].content_hash)
        self.assertNotEqual(items[0].item_id, items[1].item_id)

        # Both can be moved; the detail file holds two distinct blocks.
        text += "\n## 保持\n- 保持する小さな項目\n"
        self.memory_path.write_text(text, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = ["保持"]
        plan_path, plan = self.make_plan(config=config, text=text)
        self.assertEqual(len(plan["items"]), 2)
        report = memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(len(report.applied), 2)
        blocks = memory_doctor.parse_detail_blocks(self.detail_path.read_text(encoding="utf-8"))
        self.assertEqual(len(blocks), 2)

    def test_mismatched_detail_block_aborts_apply(self):
        # v5: a detail block whose content differs from the planned
        # item is never overwritten (it may be a human edit).  apply
        # stops and the existing block is left exactly as it was.
        plan_path, plan = self.make_plan()
        text = self.memory_path.read_text(encoding="utf-8")
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        first = items[plan["items"][0]["id"]]
        edited = (
            "# memory detail — memory-doctor\n\n"
            f"### {first.section} — {first.title} "
            f"<!-- memory-doctor-id: {first.item_id} -->\n\n"
            "人が詳細ファイルを編集した内容です。自動で上書きされてはいけません。\n"
        )
        self.detail_path.write_text(edited, encoding="utf-8")
        before = self.memory_path.read_bytes()
        with self.assertRaises(OSError) as caught:
            memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertIn("BROKEN", str(caught.exception))
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertEqual(self.detail_path.read_text(encoding="utf-8"), edited)

    def test_apply_rejects_plan_with_protected_item_added(self):
        self.memory_path.write_text(EXCLUSION_TEXT, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = ["絶対ルール"]
        plan_path, plan = self.make_plan(config=config, text=EXCLUSION_TEXT)
        items = memory_doctor.all_items(memory_doctor.parse_sections(EXCLUSION_TEXT))
        protected = next(i for i in items if i.section == "絶対ルール")
        plan["items"].append({
            "id": protected.item_id,
            "section": protected.section,
            "line_number": protected.line_number,
            "title": protected.title,
            "item_sha256": protected.content_hash,
            "original_bytes": protected.byte_length,
            "replacement_bytes": 10,
            "estimated_saving_bytes": 10,
        })
        plan_path.write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
        before = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertFalse(self.detail_path.exists())

    def test_apply_aborts_when_config_changed_after_plan(self):
        plan_path, _plan = self.make_plan()
        config2 = copy.deepcopy(self.config)
        config2["overflow_plan"]["protected_sections"] = ["絶対ルール", "現在の問題"]
        before = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_apply(config2, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertFalse(self.detail_path.exists())

    def test_check_detects_unapplied_after_partial_failure(self):
        plan_path, _plan = self.make_plan()
        with self.patch_memory_replace_failure():
            with self.assertRaises(memory_doctor.PartialApplyError):
                memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertIn("UNAPPLIED", statuses)
        self.assertEqual(memory_doctor.check_exit_code(results), memory_doctor.EXIT_INTEGRITY)

    def test_check_detects_orphan_detail_block(self):
        _plan_path, plan = self.make_plan()
        text = self.memory_path.read_text(encoding="utf-8")
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        targets = [items[entry["id"]] for entry in plan["items"]]
        # Detail blocks exist but no reference and no moves record.
        memory_doctor.append_to_detail(self.detail_path, self.memory_path, targets, TODAY, NOW)
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertIn("ORPHAN", statuses)
        self.assertEqual(memory_doctor.check_exit_code(results), memory_doctor.EXIT_INTEGRITY)

    def test_check_detects_duplicate_block(self):
        plan_path, plan = self.make_plan()
        memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        text = MEMORY_TEXT
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        moved = items[plan["items"][0]["id"]]
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("\n" + moved.text + "\n")
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertIn("DUPLICATE", statuses)
        self.assertEqual(memory_doctor.check_exit_code(results), memory_doctor.EXIT_INTEGRITY)

    def test_apply_refuses_symlink_detail_file(self):
        plan_path, _plan = self.make_plan()
        elsewhere = self.root / "elsewhere.md"
        elsewhere.write_text("do not touch", encoding="utf-8")
        self.detail_path.symlink_to(elsewhere)
        before = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertEqual(elsewhere.read_text(encoding="utf-8"), "do not touch")

    def test_stale_lock_is_auto_recovered(self):
        plan_path, _plan = self.make_plan()
        (self.root / ".memory-doctor.lock").write_text(
            json.dumps({"pid": 999999, "created_at": "2026-12-09T00:00:00"}),
            encoding="utf-8",
        )
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(report.status, "success")
        self.assertFalse((self.root / ".memory-doctor.lock").exists())

    def test_tilde_and_long_fences_not_split(self):
        text = (
            "# MEMORY.md\n\n## 事業\n"
            "- チルダの項目：フェンスにチルダを使う項目です。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、フェンスの中身ごと1つの項目として扱われることを確認するための文章をここに書きます。\n"
            "~~~\n- 項目風の行\n~~~\n"
            "- 長いフェンスの項目：バッククォート4つのフェンスを使う項目です。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、内側のフェンスに惑わされず1つの項目として扱われることを確認するための文章をここに書きます。\n"
            "````\n```\n- 内側の項目風の行\n```\n````\n"
            "\n## 保持\n- 保持する小さな項目\n"
        )
        items = memory_doctor.all_items(memory_doctor.parse_sections(text))
        self.assertEqual(len(items), 3)
        self.assertFalse(any(item.parse_warning for item in items))
        self.memory_path.write_text(text, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = ["保持"]
        plan_path, plan = self.make_plan(config=config, text=text)
        self.assertEqual(len(plan["items"]), 2)
        report = memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(len(report.applied), 2)
        detail_text = self.detail_path.read_text(encoding="utf-8")
        self.assertIn("- 項目風の行", detail_text)
        self.assertIn("- 内側の項目風の行", detail_text)

    def test_over_budget_with_no_candidates(self):
        text = (
            "# MEMORY.md\n\n## 絶対ルール\n"
            "- 大きなルール項目：このセクションは保護対象です。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、保護セクションの項目は予算超過でも移出されないことを確認するための文章をここに書きます。\n"
        )
        self.memory_path.write_text(text, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = ["絶対ルール"]
        self.config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        plan_path, plan = self.make_plan(config=config, text=text)
        self.assertEqual(plan["items"], [])
        self.assertTrue(plan["no_candidates"])
        # The plan command also reports the shortfall with exit code 1.
        output = self.root / "nc-plan.json"
        code = memory_doctor.main(
            ["--config", str(self.config_path), "--today", "2026-12-09",
             "overflow-plan", "--output", str(output)]
        )
        self.assertEqual(code, 1)
        # apply: over budget but nothing movable -> exit code 1, not 0.
        report = memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(report.status, "no_candidates")
        self.assertEqual(self.apply_cli(plan_path, "--yes"), 1)
        self.assertEqual(self.backups(), [])
        self.assertFalse(self.detail_path.exists())

    def test_default_minimum_item_bytes_actually_shrinks(self):
        # The reference line left behind is roughly 300 bytes, so the
        # old default of 200 admitted items that could never shrink
        # the file.  The built-in default is now 400.
        self.assertEqual(
            memory_doctor.DEFAULT_CONFIG["overflow_plan"]["minimum_item_bytes"],
            400,
        )
        body = "移出の閾値を確認するための説明です。" * 6
        item_line = f"- 中規模の項目：{body}"
        item_bytes = len((item_line + "\n").encode("utf-8"))
        self.assertTrue(200 < item_bytes < 400)
        text = f"# MEMORY.md\n\n## 事業\n{item_line}\n"
        self.memory_path.write_text(text, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = []
        # With an explicit 200 the item is a candidate and is moved.
        config["overflow_plan"]["minimum_item_bytes"] = 200
        _plan_path, plan = self.make_plan(config=config, text=text)
        self.assertEqual(len(plan["items"]), 1)
        # With the key absent, the built-in default (400) applies and
        # the same item is below the minimum.
        del config["overflow_plan"]["minimum_item_bytes"]
        _plan_path, plan = self.make_plan(config=config, text=text)
        self.assertEqual(plan["items"], [])
        self.assertTrue(plan["no_candidates"])

    def test_no_candidates_plan_explains_why(self):
        text = (
            "# MEMORY.md\n\n## 絶対ルール\n"
            "- 大きなルール項目：このセクションは保護対象です。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、保護セクションの項目は予算超過でも移出されないことを確認するための文章をここに書きます。\n"
            "\n## 事業\n"
            "- 小さな項目：短い記録です。\n"
        )
        self.memory_path.write_text(text, encoding="utf-8")
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = ["絶対ルール"]
        config["overflow_plan"]["minimum_item_bytes"] = 400
        self.config_path.write_text(
            json.dumps(config, ensure_ascii=False), encoding="utf-8"
        )
        _plan_path, plan = self.make_plan(config=config, text=text)
        self.assertEqual(plan["items"], [])
        self.assertTrue(plan["no_candidates"])
        joined = "\n".join(plan["warnings"])
        self.assertIn("no items were selected", joined)
        self.assertIn("protected section: 1", joined)
        self.assertIn("below minimum_item_bytes (400 bytes)", joined)

    def test_plan_items_include_selection_reason(self):
        _plan_path, plan = self.make_plan()
        self.assertEqual(len(plan["items"]), 2)
        for entry in plan["items"]:
            self.assertIn("largest-saving order", entry["selection_reason"])
            self.assertIn("rank", entry["selection_reason"])
            self.assertIn(
                f"saves {entry['estimated_saving_bytes']} bytes",
                entry["selection_reason"],
            )
        ranks = {
            entry["selection_reason"].split("rank ")[1].split(" ")[0]
            for entry in plan["items"]
        }
        self.assertEqual(ranks, {"1", "2"})

    def test_overflow_plan_cli_prints_selection_reasons(self):
        output = self.root / "reason-plan.json"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = memory_doctor.main(
                ["--config", str(self.config_path), "--today", "2026-12-09",
                 "overflow-plan", "--output", str(output)]
            )
        self.assertEqual(code, 0)
        printed = stdout.getvalue()
        self.assertIn("Items selected: 2", printed)
        self.assertIn("largest-saving order", printed)

    def test_plan_output_collision_with_memory_is_refused(self):
        before = self.memory_path.read_bytes()
        code = memory_doctor.main(
            ["--config", str(self.config_path), "--today", "2026-12-09",
             "overflow-plan", "--output", str(self.memory_path)]
        )
        self.assertEqual(code, memory_doctor.EXIT_ERROR)
        self.assertEqual(self.memory_path.read_bytes(), before)
        daily = self.root / "memory" / "2026-10-01.md"
        daily_before = daily.read_bytes()
        code = memory_doctor.main(
            ["--config", str(self.config_path), "--today", "2026-12-09",
             "overflow-plan", "--output", str(daily)]
        )
        self.assertEqual(code, memory_doctor.EXIT_ERROR)
        self.assertEqual(daily.read_bytes(), daily_before)

    def test_allowlist_mode_moves_only_marked_items(self):
        text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 許可された項目：この項目は移出を許可されています。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、印のついた項目だけが候補になることを確認するための文章をここに書きます。<!-- memory-doctor:allow -->\n"
            "- 通常の項目：この項目は移出できます。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、無印の項目は候補から外れることを確認するための文章をここに書きます。背景と経緯と確認事項をすべて記録します。\n"
        )
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["allowlist_mode"] = True
        comp = memory_doctor.compute_overflow(text, config, self.root, TODAY)
        self.assertEqual({c.title for c in comp.selected}, {"許可された項目"})
        reasons = "\n".join(e.reason for e in comp.excluded)
        self.assertIn("allow", reasons)

    def test_item_title_variants(self):
        self.assertEqual(
            memory_doctor.item_title("- 直接予約の料金取り込み：2026-10-02 に失敗"),
            "直接予約の料金取り込み",
        )
        self.assertEqual(
            memory_doctor.item_title("- Report: weekly summary of sales"),
            "Report",
        )
        # A date/time-only head is not a usable title: the whole first
        # line is kept instead of just the date.
        self.assertEqual(
            memory_doctor.item_title("- 2026-12-14 23:59：GR IV 抽選の締切（原宿店舗での本人確認が必要）"),
            "2026-12-14 23:59：GR IV 抽選の締切（原宿店舗での本人確認が必要）",
        )
        self.assertEqual(
            memory_doctor.item_title("- 期限：2026-12-14 の対応"),
            "期限：2026-12-14 の対応",
        )

    # -- v5: crash-state verification via the planned hash -------------------
    def crash_after_replace(self, plan_path):
        """Run apply with a simulated crash between the memory
        replacement and the closing moves record.  Returns the
        sidecar path; the sidecar is left in the "prepared" state."""
        original = memory_doctor.write_moves_sidecar
        calls = {"count": 0}

        def flaky(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 2:
                raise RuntimeError("simulated crash after replace")
            return original(*args, **kwargs)

        with mock.patch.object(
            memory_doctor, "write_moves_sidecar", side_effect=flaky
        ):
            with self.assertRaises(RuntimeError):
                memory_doctor.run_apply(
                    self.config, self.root, plan_path, yes=True, now=NOW
                )
        sidecars = list(self.root.glob("*.moves.json"))
        self.assertEqual(len(sidecars), 1)
        return sidecars[0]

    def test_crash_after_replace_is_not_unapplied_and_restore_verifies(self):
        plan_path, _plan = self.make_plan()
        original_bytes = self.memory_path.read_bytes()
        sidecar_path = self.crash_after_replace(plan_path)
        data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        self.assertEqual(data["status"], "prepared")
        self.assertIsNone(data["memory_sha256_after"])
        self.assertEqual(
            data["memory_sha256_after_planned"],
            memory_doctor.sha256_hex(self.memory_path.read_bytes()),
        )
        # check cross-references the actual file state: the apply did
        # finish, so this is not an interrupted apply.
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertNotIn("UNAPPLIED", statuses)
        self.assertNotEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_INTEGRITY,
        )
        # restore verifies through the planned hash and runs without
        # --force.
        backup_path = Path(str(sidecar_path)[: -len(".moves.json")])
        restore = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, yes=True
        )
        self.assertEqual(restore.status, "restored")
        self.assertFalse(restore.forced)
        self.assertEqual(self.memory_path.read_bytes(), original_bytes)

    def test_repair_completes_prepared_record(self):
        plan_path, plan = self.make_plan()
        sidecar_path = self.crash_after_replace(plan_path)
        report = memory_doctor.run_repair(self.config, self.root, yes=True, now=NOW)
        self.assertEqual(
            sorted(report.resolved_unapplied),
            sorted(entry["id"] for entry in plan["items"]),
        )
        self.assertEqual(report.sidecars_updated, [str(sidecar_path)])
        data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        self.assertEqual(data["status"], "applied")
        self.assertEqual(
            data["memory_sha256_after"], data["memory_sha256_after_planned"]
        )

    def test_repair_cleans_duplicates_after_restore(self):
        plan_path, plan = self.make_plan()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        backup_path = Path(report.backup_path)
        memory_doctor.run_restore(self.config, self.root, backup_path, now=NOW, yes=True)
        # After a default restore the detail copies are duplicates.
        results = memory_doctor.run_check(self.config, self.root)
        self.assertIn("DUPLICATE", {r.status for r in results})
        # Dry-run repair reports them but changes nothing.
        detail_before = self.detail_path.read_bytes()
        repair_plan_path = self.root / "repair-plan.json"
        dry = memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            output_path=repair_plan_path,
        )
        self.assertEqual(dry.status, "dry-run")
        self.assertEqual(
            sorted(dry.removed_duplicates),
            sorted(entry["id"] for entry in plan["items"]),
        )
        self.assertEqual(self.detail_path.read_bytes(), detail_before)
        # The real repair removes them (with a detail backup), and
        # check is clean afterwards.  Since v8 the removal runs
        # against the plan the dry run wrote.
        done = memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW,
            plan_path=repair_plan_path,
        )
        self.assertEqual(
            sorted(done.removed_duplicates),
            sorted(entry["id"] for entry in plan["items"]),
        )
        self.assertTrue(done.detail_backups)
        detail_text = self.detail_path.read_text(encoding="utf-8")
        for entry in plan["items"]:
            self.assertNotIn(f"memory-doctor-id: {entry['id']}", detail_text)
        results = memory_doctor.run_check(self.config, self.root)
        self.assertFalse(
            {r.status for r in results} & memory_doctor.INTEGRITY_STATUSES
        )

    def test_repair_keeps_orphan_blocks_by_default(self):
        # v6: repair never deletes orphans by default -- an orphan
        # may be the only copy of its text.  (These blocks do have a
        # spare copy in the memory file, but without --purge-orphans
        # they are still only reported and kept.)
        _plan_path, plan = self.make_plan()
        text = self.memory_path.read_text(encoding="utf-8")
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        targets = [items[entry["id"]] for entry in plan["items"]]
        memory_doctor.append_to_detail(self.detail_path, self.memory_path, targets, TODAY, NOW)
        report = memory_doctor.run_repair(self.config, self.root, yes=True, now=NOW)
        self.assertEqual(
            sorted(report.orphans),
            sorted(entry["id"] for entry in plan["items"]),
        )
        self.assertEqual(
            sorted(report.kept_orphans),
            sorted(entry["id"] for entry in plan["items"]),
        )
        self.assertEqual(report.purged_orphans, [])
        blocks = memory_doctor.parse_detail_blocks(self.detail_path.read_text(encoding="utf-8"))
        self.assertEqual(
            sorted(blocks), sorted(entry["id"] for entry in plan["items"])
        )

    # -- v5: locks -------------------------------------------------------------
    def test_stale_lock_recovery_race_only_one_proceeds(self):
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text(
            json.dumps({
                "pid": 999999,
                "hostname": memory_doctor.socket.gethostname(),
                "created_at": "2026-12-09T00:00:00",
            }),
            encoding="utf-8",
        )
        first = memory_doctor.FileLock(lock_path)
        second = memory_doctor.FileLock(lock_path)
        outcomes = [first._remove_if_stale(), second._remove_if_stale()]
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertFalse(lock_path.exists())

    def test_foreign_host_lock_is_never_recovered(self):
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text(
            json.dumps({
                "pid": 999999,
                "hostname": "some-other-host.invalid",
                "created_at": "2026-12-09T00:00:00",
            }),
            encoding="utf-8",
        )
        lock = memory_doctor.FileLock(lock_path)
        self.assertFalse(lock._remove_if_stale())
        self.assertTrue(lock_path.exists())
        with self.assertRaises(memory_doctor.AbortError):
            lock.acquire()

    # -- v5: stable IDs ---------------------------------------------------------
    def test_item_id_stable_when_other_item_inserted_before(self):
        def ids_for(text):
            return {
                item.title: item.item_id
                for item in memory_doctor.all_items(
                    memory_doctor.parse_sections(text)
                )
            }

        base = (
            "# MEMORY.md\n\n## 事業\n"
            "- 項目A：Aの内容です。\n"
            "- 項目B：Bの内容です。\n"
        )
        extended = (
            "# MEMORY.md\n\n## 事業\n"
            "- 項目X：まったく別の内容の項目です。\n"
            "- 項目A：Aの内容です。\n"
            "- 項目B：Bの内容です。\n"
        )
        before = ids_for(base)
        after = ids_for(extended)
        self.assertEqual(before["項目A"], after["項目A"])
        self.assertEqual(before["項目B"], after["項目B"])
        self.assertNotEqual(after["項目X"], after["項目A"])

    # -- v5: protected section existence -----------------------------------------
    def test_protected_section_name_mismatch_aborts_plan(self):
        config = copy.deepcopy(self.config)
        config["overflow_plan"]["protected_sections"] = ["存在しない節"]
        with self.assertRaises(memory_doctor.ProtectedSectionError) as caught:
            memory_doctor.build_overflow_plan(MEMORY_TEXT, config, self.root, TODAY)
        # v7: the error lists the headings that are actually
        # present, so the wrong name can be fixed quickly.
        self.assertIn("現在の問題", str(caught.exception))
        self.assertIn("存在しない節", str(caught.exception))
        # v7: the CLI maps it to exit code 3 (an abort -- nothing
        # was changed), not the runtime-error code 2.
        self.config_path.write_text(
            json.dumps(config, ensure_ascii=False), encoding="utf-8"
        )
        code = memory_doctor.main(
            ["--config", str(self.config_path), "--today", "2026-12-09",
             "overflow-plan", "--output", str(self.root / "x-plan.json")]
        )
        self.assertEqual(code, memory_doctor.EXIT_ABORTED)

    def test_protected_section_name_mismatch_aborts_apply(self):
        plan_path, plan = self.make_plan()
        # Re-sign the plan with the recorded config hash removed so
        # the existence check (not the config-hash check) is what
        # fires, and use a configuration whose protected name matches
        # no heading.
        plan["config_sha256"] = None
        plan["plan_digest"] = memory_doctor.plan_digest_for(plan)
        plan_path.write_text(
            json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        config = copy.deepcopy(self.config)
        config["overflow_plan"]["protected_sections"] = ["存在しない節"]
        before = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.ProtectedSectionError):
            memory_doctor.run_apply(config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertFalse(self.detail_path.exists())

    def test_plan_records_matched_protected_sections(self):
        _plan_path, plan = self.make_plan()
        self.assertEqual(plan["protected_sections_matched"], ["解決済み"])
        self.assertEqual(plan["plan_digest"], memory_doctor.plan_digest_for(plan))

    def test_plan_digest_detects_hand_edit(self):
        plan_path, plan = self.make_plan()
        plan["items"][0]["title"] = "手で書き換えた題名"
        plan_path.write_text(
            json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        before = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        self.assertEqual(self.memory_path.read_bytes(), before)
        self.assertFalse(self.detail_path.exists())

    # -- v5: partial-failure phase ------------------------------------------------
    def test_partial_apply_json_includes_phase(self):
        plan_path, _plan = self.make_plan()
        import io, contextlib
        buffer = io.StringIO()
        with self.patch_memory_replace_failure():
            with contextlib.redirect_stdout(buffer):
                code = self.apply_cli(plan_path, "--yes", "--json")
        self.assertEqual(code, memory_doctor.EXIT_PARTIAL_FAILURE)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["status"], "partial_failure")
        self.assertEqual(payload["phase"], "pre_replace")

    # -- v5: title truncation -------------------------------------------------------
    def test_item_title_truncation_keeps_symbols_closed(self):
        line = "- 項目の説明です `" + "d" * 120 + "` 終わりまで書きます"
        title = memory_doctor.item_title(line)
        self.assertLessEqual(len(title), memory_doctor.TITLE_MAX_CHARS)
        self.assertTrue(title.endswith("…"))
        self.assertEqual(title.count("`") % 2, 0)

        line = "- 項目の説明が長く続きます [補足の説明 " + "e" * 120
        title = memory_doctor.item_title(line)
        self.assertLessEqual(len(title), memory_doctor.TITLE_MAX_CHARS)
        self.assertTrue(title.endswith("…"))
        self.assertLessEqual(title.count("["), title.count("]"))

    # -- v5: base_dir ------------------------------------------------------------------
    def test_base_dir_resolves_relative_paths(self):
        cfg_dir = self.root / "cfg"
        cfg_dir.mkdir()
        config = copy.deepcopy(self.config)
        config["base_dir"] = str(self.root)
        config_file = cfg_dir / "config.json"
        config_file.write_text(
            json.dumps(config, ensure_ascii=False), encoding="utf-8"
        )
        loaded, config_dir, _path = memory_doctor.load_config(config_file)
        self.assertEqual(config_dir, self.root.resolve())
        results = memory_doctor.run_check(loaded, config_dir)
        by_name = {r.name: r for r in results}
        self.assertEqual(by_name["MEMORY.md"].status, "OVER")

    # -- backup naming ------------------------------------------------------------------
    def test_backup_name_collision_gets_unique_name(self):
        data = self.memory_path.read_bytes()
        first = memory_doctor.make_backup(self.memory_path, data, self.config, self.root, NOW)
        second = memory_doctor.make_backup(self.memory_path, data, self.config, self.root, NOW)
        self.assertNotEqual(first, second)
        self.assertTrue(first.is_file())
        self.assertTrue(second.is_file())
        self.assertEqual(first.read_bytes(), data)
        self.assertEqual(second.read_bytes(), data)

    # -- v6: repair never deletes an orphan without a spare copy --------------
    def append_foreign_orphan(self):
        """Append a detail block whose text exists nowhere else:
        an orphan with no spare copy."""
        foreign_text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 外部だけの項目：この文章は本体ファイルのどこにも書かれていない、詳細ファイルだけに存在する文章です。長さも十分に確保して、孤立ブロックとして扱われることを確認します。追加の文章を重ねて分量を増やします。\n"
        )
        items = memory_doctor.all_items(
            memory_doctor.parse_sections(foreign_text)
        )
        self.assertEqual(len(items), 1)
        memory_doctor.append_to_detail(
            self.detail_path, self.memory_path, items, TODAY, NOW
        )
        return items[0].item_id

    def test_repair_never_purges_orphan_without_spare_copy(self):
        orphan_id = self.append_foreign_orphan()
        # Plain repair --yes keeps it.
        report = memory_doctor.run_repair(self.config, self.root, yes=True, now=NOW)
        self.assertEqual(report.orphans, [orphan_id])
        self.assertEqual(report.kept_orphans, [orphan_id])
        self.assertEqual(report.purged_orphans, [])
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertIn(orphan_id, blocks)
        # Even --purge-orphans keeps it: there is no other copy.
        report = memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW, purge_orphans=True
        )
        self.assertEqual(report.kept_orphans, [orphan_id])
        self.assertEqual(report.purged_orphans, [])
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertIn(orphan_id, blocks)

    def test_repair_purges_orphan_only_with_flag_and_spare_copy(self):
        # Blocks appended directly (no reference, no moves record)
        # whose full text still sits in the memory file: orphans with
        # a confirmed spare copy.
        _plan_path, plan = self.make_plan()
        text = self.memory_path.read_text(encoding="utf-8")
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        targets = [items[entry["id"]] for entry in plan["items"]]
        memory_doctor.append_to_detail(self.detail_path, self.memory_path, targets, TODAY, NOW)
        expected = sorted(entry["id"] for entry in plan["items"])
        # Without the flag: kept.
        report = memory_doctor.run_repair(self.config, self.root, yes=True, now=NOW)
        self.assertEqual(report.purged_orphans, [])
        self.assertEqual(sorted(report.kept_orphans), expected)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertEqual(sorted(blocks), expected)
        # With the flag: purged, because the memory file holds a
        # copy.  (v8: the purge runs against a repair plan.)
        report = self.repair_yes(purge_orphans=True)
        self.assertEqual(sorted(report.purged_orphans), expected)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertEqual(blocks, {})

    # -- v6: restore is a dry run by default -------------------------------------
    def test_restore_dry_run_by_default_and_force_needs_yes(self):
        plan_path, _plan = self.make_plan()
        original_bytes = self.memory_path.read_bytes()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        backup_path = Path(report.backup_path)
        # Make the current state unverifiable (post-apply edit).
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 後から足した新しい決定\n")
        edited = self.memory_path.read_bytes()

        # --force without --yes: dry run, nothing written.
        restore = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, force=True
        )
        self.assertEqual(restore.status, "dry-run")
        self.assertTrue(restore.forced)
        self.assertEqual(self.memory_path.read_bytes(), edited)
        self.assertIsNotNone(restore.diff_summary)
        self.assertTrue(
            any("--force" in w and "--yes" in w for w in restore.warnings)
        )
        # The CLI agrees: exit 0, file untouched.
        code = memory_doctor.main(
            ["--config", str(self.config_path), "restore",
             "--backup", str(backup_path), "--force"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(self.memory_path.read_bytes(), edited)
        # --force together with --yes restores (v8.1: with the
        # dry run's diff digest named via confirm_diff).
        restore = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, force=True,
            yes=True, confirm_diff=restore.diff_digest,
        )
        self.assertEqual(restore.status, "restored")
        self.assertEqual(self.memory_path.read_bytes(), original_bytes)

    # -- v6: check verifies the file a reference actually names -------------------
    def test_check_broken_when_named_file_deleted_but_id_elsewhere(self):
        plan_path, _plan = self.make_plan()
        memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        # The same blocks also exist in another detail file...
        other = self.root / "overflow" / "other_detail.md"
        other.write_bytes(self.detail_path.read_bytes())
        # ...but the file the references name is gone.
        self.detail_path.unlink()
        results = memory_doctor.run_check(self.config, self.root)
        ref_results = [r for r in results if r.name.startswith("references")]
        self.assertEqual(ref_results[0].status, "BROKEN")
        self.assertEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_INTEGRITY,
        )

    def test_check_survives_crlf_detail_file(self):
        plan_path, _plan = self.make_plan()
        memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        data = self.detail_path.read_bytes()
        self.detail_path.write_bytes(data.replace(b"\n", b"\r\n"))
        results = memory_doctor.run_check(self.config, self.root)
        ref_results = [r for r in results if r.name.startswith("references")]
        self.assertEqual(ref_results[0].status, "OK")
        self.assertNotIn("BROKEN", {r.status for r in results})

    # -- v6/v7: lock environment identity ----------------------------------------------
    def test_lock_from_previous_boot_same_host_is_recovered(self):
        # v7 rule change: a lock whose host name matches but whose
        # environment (boot ID) differs is a leftover from a
        # previous boot of the same host.  Its PID cannot be
        # verified from this boot, so it is recovered with a
        # warning.  (In v6 this was never recovered, which wedged
        # every command after a crash + reboot.)
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text(
            json.dumps({
                "pid": 999999,
                "hostname": memory_doctor.socket.gethostname(),
                "env": "linux|boot:00000000-0000-0000-0000-000000000000",
                "created_at": "2026-12-09T00:00:00",
            }),
            encoding="utf-8",
        )
        lock = memory_doctor.FileLock(lock_path)
        self.assertTrue(lock._remove_if_stale())
        self.assertFalse(lock_path.exists())

    def test_corrupt_lock_is_never_recovered(self):
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text("this is not json {{{", encoding="utf-8")
        lock = memory_doctor.FileLock(lock_path)
        self.assertFalse(lock._remove_if_stale())
        self.assertTrue(lock_path.exists())
        with self.assertRaises(memory_doctor.AbortError):
            lock.acquire()

    # -- v6: preamble and protected-name normalization --------------------------------
    def test_preamble_bullets_are_not_items(self):
        text = (
            "- 冒頭の箇条書き：これは最初の見出しより前にあります。項目として扱われないことを確認するための文章です。長く書いて分量を確保します。\n"
            "\n"
            "# MEMORY.md\n\n## 事業\n"
            "- 通常の項目：この項目は移出できます。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、通常の項目だけが候補になることを確認するための文章をここに書きます。\n"
        )
        items = memory_doctor.all_items(memory_doctor.parse_sections(text))
        self.assertEqual([item.title for item in items], ["通常の項目"])

    def test_protected_section_config_side_normalization(self):
        text = (
            "# MEMORY.md\n\n## 決定事項（変更禁止）\n"
            "- 重要な決定の項目：この決定は確定済みとして扱います。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、保護が効くことを確認するための文章をここに書きます。背景と経緯と確認事項をすべて記録します。\n"
            "\n## 事業\n"
            "- 通常の項目：この項目は移出できます。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、この項目だけが候補に残ることを確認するための文章をここに書きます。背景と経緯と確認事項をすべて記録します。\n"
        )
        config = copy.deepcopy(self.config)
        config["files"][0]["budget_bytes"] = 100
        config["overflow_plan"]["protected_sections"] = ["決定事項（変更禁止）"]
        _plan_text, plan = memory_doctor.build_overflow_plan(
            text, config, self.root, TODAY
        )
        # The configured name (with its parenthetical note) matches
        # the heading after the same normalization on both sides.
        self.assertEqual(plan["protected_sections_matched"], ["決定事項"])
        self.assertEqual(
            [entry["title"] for entry in plan["items"]], ["通常の項目"]
        )
        reasons = "\n".join(e["reason"] for e in plan["excluded"])
        self.assertIn("protected section", reasons)

    # -- v6: repair partial failure ------------------------------------------------------
    def test_repair_partial_failure_reports_processed_and_pending(self):
        plan_path, plan = self.make_plan()
        report = memory_doctor.run_apply(self.config, self.root, plan_path, yes=True, now=NOW)
        backup_path = Path(report.backup_path)
        memory_doctor.run_restore(self.config, self.root, backup_path, now=NOW, yes=True)
        # Both moved blocks are duplicates now.  Split them across
        # two detail files so a failure on the second file is a
        # genuine partial failure.
        text = MEMORY_TEXT
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        first_id, second_id = (entry["id"] for entry in plan["items"])
        second_file = self.root / "overflow" / "memory_detail_2026-12-10.md"
        memory_doctor.append_to_detail(
            second_file, self.memory_path, [items[second_id]], TODAY, NOW
        )
        memory_doctor.remove_detail_blocks(self.detail_path, {second_id})

        original_remove = memory_doctor.remove_detail_blocks

        def flaky_remove(path, ids):
            if Path(path) == second_file:
                raise OSError("simulated write failure")
            return original_remove(path, ids)

        import io, contextlib
        buffer = io.StringIO()
        # v8: removing blocks requires a plan, so the dry run writes
        # one first; the failing execution then runs against it.
        repair_plan_path = self.root / "repair-plan.json"
        memory_doctor.main(
            ["--config", str(self.config_path), "repair",
             "--output", str(repair_plan_path)]
        )
        with mock.patch.object(
            memory_doctor, "remove_detail_blocks", side_effect=flaky_remove
        ):
            with contextlib.redirect_stdout(buffer):
                code = memory_doctor.main(
                    ["--config", str(self.config_path), "repair",
                     "--yes", "--plan", str(repair_plan_path), "--json"]
                )
        self.assertEqual(code, memory_doctor.EXIT_PARTIAL_FAILURE)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["status"], "partial_failure")
        self.assertEqual(payload["processed"], [first_id])
        self.assertEqual(payload["pending"], [second_id])
        # The first file was cleaned; the second still holds its block.
        blocks_a = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertNotIn(first_id, blocks_a)
        blocks_b = memory_doctor.parse_detail_blocks(
            second_file.read_text(encoding="utf-8")
        )
        self.assertIn(second_id, blocks_b)


    # -- v7: dual hashes and hash versions --------------------------------
    def write_detail_block(self, path, item_id, text, section="事業", title="題名"):
        path.write_text(
            "# memory detail — memory-doctor\n\n"
            f"### {section} — {title} "
            f"<!-- memory-doctor-id: {item_id} -->\n\n"
            f"{text}\n",
            encoding="utf-8",
        )

    def test_v1_reference_verifies_with_raw_hash(self):
        # A legacy (version 1) reference: the recorded sha256 is the
        # RAW hash of the block text (pre-v6 hashing had no
        # normalization).
        block_text = "レガシーな項目の全文です。行末の空白も含みます。  \n次の行です。"
        item_id = "ovf-aaaaaaaaaaa1"
        raw = memory_doctor.raw_hash_for(block_text)
        self.assertNotEqual(raw, memory_doctor.content_hash_for(block_text))
        self.write_detail_block(self.detail_path, item_id, block_text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} sha256:{raw} -->\n"
            )
        results = memory_doctor.run_check(self.config, self.root)
        ref_results = [r for r in results if r.name.startswith("references")]
        self.assertEqual(ref_results[0].status, "OK")
        self.assertNotIn("BROKEN", {r.status for r in results})

    def test_v1_reference_with_trailing_whitespace_not_broken(self):
        # The block text ends lines with spaces (Markdown hard
        # breaks).  Under a normalized comparison the recorded v1
        # (raw) hash would not match; v7 compares v1 references
        # against the raw hash, so this verifies.
        block_text = "1行目です。  \n2行目です。  \n3行目です。"
        item_id = "ovf-aaaaaaaaaaa2"
        raw = memory_doctor.raw_hash_for(block_text)
        self.write_detail_block(self.detail_path, item_id, block_text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} sha256:{raw} -->\n"
            )
        results = memory_doctor.run_check(self.config, self.root)
        self.assertNotIn("BROKEN", {r.status for r in results})
        self.assertNotIn("NORMALIZED_ONLY", {r.status for r in results})

    def test_normalized_only_reference_is_integrity_failure(self):
        block_text = "本文です。  \n次の行です。"
        item_id = "ovf-aaaaaaaaaaa3"
        norm = memory_doctor.content_hash_for(block_text)
        wrong_raw = memory_doctor.raw_hash_for("まったく別の文章です。")
        self.write_detail_block(self.detail_path, item_id, block_text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} hv:2 "
                f"raw:{wrong_raw} norm:{norm} -->\n"
            )
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertIn("NORMALIZED_ONLY", statuses)
        self.assertNotIn("BROKEN", statuses)
        self.assertEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_INTEGRITY,
        )

    def test_repair_rehash_reanchors_references(self):
        plan_path, plan = self.make_plan()
        report = memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        self.assertEqual(report.status, "success")
        first_id, second_id = (entry["id"] for entry in plan["items"])
        detail_text = self.detail_path.read_text(encoding="utf-8")
        # Block 1: trailing whitespace at a line end only
        # (normalized-only match).
        detail_text = detail_text.replace(
            "残っている確認事項をすべて記録する。",
            "残っている確認事項をすべて記録する。  ",
            1,
        )
        # Block 2: a real content change (broken under both hashes).
        detail_text = detail_text.replace("確認済みの事実", "確認済みの虚偽", 1)
        self.detail_path.write_text(detail_text, encoding="utf-8")
        statuses = {r.status for r in memory_doctor.run_check(self.config, self.root)}
        self.assertIn("BROKEN", statuses)
        self.assertIn("NORMALIZED_ONLY", statuses)

        memory_before = self.memory_path.read_bytes()
        # v8: without --accept-edits only the NORMALIZED_ONLY
        # reference is re-anchored; the BROKEN one (a real content
        # change) is reported as needing the explicit flag.
        dry = memory_doctor.run_rehash(self.config, self.root, yes=False, now=NOW)
        self.assertEqual(dry.status, "dry-run")
        self.assertEqual(dry.rehashed, [first_id])
        self.assertEqual(dry.rehash_needs_accept, [second_id])
        self.assertEqual(self.memory_path.read_bytes(), memory_before)

        # With --accept-edits, the dry run shows the diff against
        # the original text and writes a plan; executing the plan
        # re-anchors both.
        rehash_plan_path = self.root / "rehash-plan.json"
        dry2 = memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW,
            accept_edits=True, output_path=rehash_plan_path,
        )
        self.assertEqual(dry2.rehashed, sorted([first_id, second_id]))
        self.assertIn(second_id, dry2.rehash_diffs)
        self.assertIn("確認済みの虚偽", dry2.rehash_diffs[second_id])
        self.assertEqual(self.memory_path.read_bytes(), memory_before)

        done = memory_doctor.run_rehash(
            self.config, self.root, yes=True, now=NOW,
            accept_edits=True, plan_path=rehash_plan_path,
        )
        self.assertEqual(done.rehashed, sorted([first_id, second_id]))
        self.assertIsNotNone(done.memory_backup_path)
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertNotIn("BROKEN", statuses)
        self.assertNotIn("NORMALIZED_ONLY", statuses)
        # The moves record was updated to the re-anchored hashes.
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        sidecars = list(self.root.glob("*.moves.json"))
        self.assertEqual(len(sidecars), 1)
        data = json.loads(sidecars[0].read_text(encoding="utf-8"))
        by_id = {entry["id"]: entry for entry in data["items"]}
        for item_id in (first_id, second_id):
            self.assertEqual(by_id[item_id]["hash_version"], 2)
            self.assertEqual(
                by_id[item_id]["item_raw_sha256"],
                memory_doctor.raw_hash_for(blocks[item_id]),
            )
        # A reference whose block is gone cannot be re-anchored.
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                "- 消えた参照 <!-- memory-doctor-ref: ovf-fffffffffff1 -->\n"
            )
        report2 = memory_doctor.run_rehash(
            self.config, self.root, yes=True, now=NOW
        )
        self.assertEqual(report2.rehash_unresolved, ["ovf-fffffffffff1"])
        self.assertEqual(report2.rehashed, [])

    def test_purge_requires_exact_raw_copy(self):
        text = (
            "孤立した項目の全文です。これはどこにも参照されておらず、"
            "詳細ファイルの中だけに存在する文章です。分量を確保するために"
            "もう少し文章を重ねておきます。"
        )
        first = self.root / "overflow" / "a_detail.md"
        second = self.root / "overflow" / "b_detail.md"
        self.write_detail_block(first, "ovf-bbbbbbbbbbb1", text)
        # The other "copy" differs only by trailing whitespace:
        # same normalized hash, different raw hash.  It must not
        # count as a spare copy.
        self.write_detail_block(second, "ovf-bbbbbbbbbbb2", text + "  ")
        report = memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW, purge_orphans=True
        )
        self.assertEqual(report.purged_orphans, [])
        self.assertIn(
            "ovf-bbbbbbbbbbb1",
            memory_doctor.parse_detail_blocks(first.read_text(encoding="utf-8")),
        )
        # With an exact copy in place, the purge goes through
        # (against a repair plan, as v8 requires).
        self.write_detail_block(second, "ovf-bbbbbbbbbbb2", text)
        report = self.repair_yes(purge_orphans=True)
        self.assertIn("ovf-bbbbbbbbbbb1", report.purged_orphans)
        self.assertNotIn(
            "ovf-bbbbbbbbbbb1",
            memory_doctor.parse_detail_blocks(first.read_text(encoding="utf-8")),
        )

    def test_backup_named_files_are_excluded_from_scans(self):
        # v8: a backup-named file is excluded only when it also
        # sits in the backup directory, so this test points the
        # backup directory at the overflow directory.
        config = copy.deepcopy(self.config)
        config["apply"] = {"backup_directory": "overflow"}
        stray = self.root / "overflow" / "stray.bak-20260101.md"
        self.write_detail_block(
            stray, "ovf-ccccccccccc1", "バックアップの中だけにある文章です。"
        )
        results = memory_doctor.run_check(config, self.root)
        self.assertNotIn("ORPHAN", {r.status for r in results})
        # v8.1: that layout (backup directory == overflow
        # directory) is one of the overlapping-folder settings the
        # write commands refuse outright, so the purge half of the
        # original test now runs in a legal layout: the only other
        # copy sits in a backup file inside a dedicated backup
        # directory, which is never a scan source, so it cannot
        # count as the spare copy that would let an orphan be
        # purged.
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_repair(
                config, self.root, yes=True, now=NOW, purge_orphans=True
            )
        config2 = copy.deepcopy(self.config)
        config2["apply"] = {"backup_directory": "backups"}
        backup_copy = self.root / "backups" / "stray.bak-20260101.md"
        backup_copy.parent.mkdir(parents=True, exist_ok=True)
        text = (
            "孤立した項目の全文です。別の写しはバックアップファイルの"
            "中だけにあります。本物は消えてはいけません。文章を重ねて"
            "分量を確保します。"
        )
        detail = self.root / "overflow" / "a_detail.md"
        self.write_detail_block(detail, "ovf-ccccccccccc2", text)
        self.write_detail_block(backup_copy, "ovf-ccccccccccc3", text)
        report = memory_doctor.run_repair(
            config2, self.root, yes=True, now=NOW, purge_orphans=True
        )
        self.assertEqual(report.purged_orphans, [])
        self.assertIn(
            "ovf-ccccccccccc2",
            memory_doctor.parse_detail_blocks(detail.read_text(encoding="utf-8")),
        )

    # -- v7: repair plan pinning -------------------------------------------
    def make_duplicate_state(self):
        plan_path, plan = self.make_plan()
        report = memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        backup_path = Path(report.backup_path)
        memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, yes=True
        )
        return plan

    def test_repair_plan_pins_targets(self):
        plan = self.make_duplicate_state()
        repair_plan_path = self.root / "repair-plan.json"
        dry = memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            output_path=repair_plan_path,
        )
        self.assertEqual(dry.plan_path, str(repair_plan_path))
        self.assertTrue(repair_plan_path.is_file())
        # Change the detail file after the plan (a comment above
        # the first block heading: the file hash changes, the block
        # contents do not): executing the plan must abort with exit
        # code 3 and change nothing.
        original_detail = self.detail_path.read_text(encoding="utf-8")
        self.detail_path.write_text(
            "<!-- hand edit -->\n" + original_detail, encoding="utf-8"
        )
        edited = self.detail_path.read_bytes()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_repair(
                self.config, self.root, yes=True, now=NOW,
                plan_path=repair_plan_path,
            )
        self.assertEqual(self.detail_path.read_bytes(), edited)
        code = memory_doctor.main(
            ["--config", str(self.config_path), "repair", "--yes",
             "--plan", str(repair_plan_path)]
        )
        self.assertEqual(code, memory_doctor.EXIT_ABORTED)
        self.assertEqual(self.detail_path.read_bytes(), edited)
        # A fresh plan against the current state executes fine.
        repair_plan2 = self.root / "repair-plan2.json"
        memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            output_path=repair_plan2,
        )
        done = memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW,
            plan_path=repair_plan2,
        )
        self.assertEqual(
            sorted(done.removed_duplicates),
            sorted(entry["id"] for entry in plan["items"]),
        )

    # -- v7: repair journal ---------------------------------------------------
    def make_partial_repair(self):
        plan_path, plan = self.make_plan()
        report = memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        backup_path = Path(report.backup_path)
        memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, yes=True
        )
        text = MEMORY_TEXT
        items = {item.item_id: item for item in memory_doctor.all_items(memory_doctor.parse_sections(text))}
        first_id, second_id = (entry["id"] for entry in plan["items"])
        second_file = self.root / "overflow" / "memory_detail_2026-12-10.md"
        memory_doctor.append_to_detail(
            second_file, self.memory_path, [items[second_id]], TODAY, NOW
        )
        memory_doctor.remove_detail_blocks(self.detail_path, {second_id})
        original_remove = memory_doctor.remove_detail_blocks

        def flaky_remove(path, ids):
            if Path(path) == second_file:
                raise OSError("simulated write failure")
            return original_remove(path, ids)

        # v8: the removal runs against a plan written by a dry run.
        repair_plan_path = self.root / "repair-plan.json"
        memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            output_path=repair_plan_path,
        )
        with mock.patch.object(
            memory_doctor, "remove_detail_blocks", side_effect=flaky_remove
        ):
            with self.assertRaises(memory_doctor.PartialRepairError):
                memory_doctor.run_repair(
                    self.config, self.root, yes=True, now=NOW,
                    plan_path=repair_plan_path,
                )
        return first_id, second_id, second_file

    def test_repair_journal_reported_and_reconciled(self):
        first_id, second_id, _second_file = self.make_partial_repair()
        journal_path = self.root / ".repair-journal.json"
        self.assertTrue(journal_path.is_file())
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        self.assertEqual(journal["status"], "in_progress")
        # check reports the unfinished journal as an integrity
        # failure.
        results = memory_doctor.run_check(self.config, self.root)
        self.assertIn("REPAIR_JOURNAL", {r.status for r in results})
        self.assertEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_INTEGRITY,
        )
        # The next repair reconciles: first file processed, second
        # still pending.
        dry = memory_doctor.run_repair(self.config, self.root, yes=False, now=NOW)
        self.assertEqual(dry.journal_processed, [first_id])
        self.assertEqual(dry.journal_pending, [second_id])
        self.assertEqual(dry.journal_unknown, [])
        # And a real run finishes the job; the journal completes and
        # check is clean.  (v8: the removal runs against a plan.)
        self.repair_yes()
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        self.assertEqual(journal["status"], "completed")
        results = memory_doctor.run_check(self.config, self.root)
        self.assertFalse(
            {r.status for r in results} & memory_doctor.INTEGRITY_STATUSES
        )

    def test_repair_journal_unknown_state_blocks_yes(self):
        _first_id, _second_id, second_file = self.make_partial_repair()
        # A hand edit to the pending file makes its state match
        # neither recorded hash: unknown.
        with second_file.open("a", encoding="utf-8") as handle:
            handle.write("手で書き換えた行\n")
        dry = memory_doctor.run_repair(self.config, self.root, yes=False, now=NOW)
        self.assertEqual(dry.journal_unknown, [str(second_file)])
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_repair(self.config, self.root, yes=True, now=NOW)

    # -- v7: unapplied duplicates close their record -------------------------
    def test_unapplied_duplicate_resolved_by_repair(self):
        plan_path, plan = self.make_plan()
        with self.patch_memory_replace_failure():
            with self.assertRaises(memory_doctor.PartialApplyError):
                memory_doctor.run_apply(
                    self.config, self.root, plan_path, yes=True, now=NOW
                )
        results = memory_doctor.run_check(self.config, self.root)
        self.assertIn("UNAPPLIED", {r.status for r in results})
        report = self.repair_yes()
        expected = sorted(entry["id"] for entry in plan["items"])
        self.assertEqual(sorted(report.removed_unapplied), expected)
        self.assertEqual(sorted(report.resolved_unapplied), expected)
        sidecars = list(self.root.glob("*.moves.json"))
        self.assertEqual(len(sidecars), 1)
        data = json.loads(sidecars[0].read_text(encoding="utf-8"))
        self.assertEqual(data.get("resolved_by"), "repair")
        self.assertFalse(memory_doctor.sidecar_is_pending(data))
        results = memory_doctor.run_check(self.config, self.root)
        self.assertFalse(
            {r.status for r in results} & memory_doctor.INTEGRITY_STATUSES
        )

    # -- v7/v8: archive orphans ------------------------------------------------
    def test_repair_archive_orphans_moves_text_to_archive_dir(self):
        orphan_id = self.append_foreign_orphan()
        report = self.repair_yes(archive_orphans=True)
        self.assertEqual(report.archived_orphans, [orphan_id])
        self.assertIsNotNone(report.archived_file)
        archive_path = Path(report.archived_file)
        self.assertTrue(archive_path.is_file())
        # v8: the archive lives in its own directory, separate from
        # both the overflow directory and the backup directory.
        self.assertEqual(
            archive_path.parent, self.root / "memory-doctor-archive"
        )
        self.assertIn(
            "外部だけの項目", archive_path.read_text(encoding="utf-8")
        )
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertNotIn(orphan_id, blocks)
        # Nothing is reported as an orphan any more.
        results = memory_doctor.run_check(self.config, self.root)
        self.assertNotIn("ORPHAN", {r.status for r in results})

    # -- v7: unlock --------------------------------------------------------------
    def test_unlock_shows_contents_and_removes_with_yes(self):
        import io, contextlib
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text(
            json.dumps({
                "pid": 4242,
                "hostname": "some-host",
                "env": "linux|boot:xyz",
                "created_at": "2026-12-09T00:00:00",
            }),
            encoding="utf-8",
        )
        result = memory_doctor.run_unlock(self.config, self.root, yes=False)
        self.assertTrue(result["exists"])
        self.assertFalse(result["removed"])
        self.assertEqual(result["info"]["pid"], 4242)
        self.assertEqual(result["info"]["hostname"], "some-host")
        self.assertTrue(lock_path.exists())
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = memory_doctor.main(
                ["--config", str(self.config_path), "unlock", "--json"]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["info"]["env"], "linux|boot:xyz")
        self.assertTrue(lock_path.exists())
        result = memory_doctor.run_unlock(self.config, self.root, yes=True)
        self.assertTrue(result["removed"])
        self.assertFalse(lock_path.exists())
        # No lock at all: still exit 0.
        code = memory_doctor.main(
            ["--config", str(self.config_path), "unlock"]
        )
        self.assertEqual(code, 0)

    # -- v7: relative reference paths ---------------------------------------------
    def test_apply_writes_relative_reference_path(self):
        plan_path, _plan = self.make_plan()
        memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        new_text = self.memory_path.read_text(encoding="utf-8")
        self.assertIn(
            "（詳細: overflow/memory_detail_2026-12-09.md#", new_text
        )
        self.assertIn("hv:2 raw:", new_text)
        self.assertIn(" norm:", new_text)
        results = memory_doctor.run_check(self.config, self.root)
        ref_results = [r for r in results if r.name.startswith("references")]
        self.assertEqual(ref_results[0].status, "OK")

    # -- v7: restore diff summary / show-diff ---------------------------------------
    def test_restore_diff_summary_counts_items_and_show_diff(self):
        plan_path, _plan = self.make_plan()
        report = memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        backup_path = Path(report.backup_path)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 後から足した新しい項目：これは復元で消えます。\n")
        dry = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW,
            force=True, show_diff=True,
        )
        restore = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW,
            force=True, yes=True, show_diff=True,
            confirm_diff=dry.diff_digest,
        )
        self.assertEqual(restore.status, "restored")
        self.assertIsNotNone(restore.diff_summary)
        self.assertGreaterEqual(
            restore.diff_summary["items_only_in_current"], 1
        )
        self.assertIsNotNone(restore.diff_text)
        self.assertIn("@@", restore.diff_text)
        self.assertIn("後から足した新しい項目", restore.diff_text)

    # -- v7: indented code warning -----------------------------------------------------
    def test_indented_lines_outside_items_warn(self):
        text = (
            "# MEMORY.md\n\n## 事業\n\n"
            "    設定ファイルの例を4字下げで書いた行です\n\n"
            "- 通常の項目：この項目は移出できます。説明文を長く書いて移出候補になる分量を確保します。追加の説明を重ねて、通常の項目だけが候補になることを確認するための文章をここに書きます。\n"
        )
        self.memory_path.write_text(text, encoding="utf-8")
        results = memory_doctor.run_check(self.config, self.root)
        warned = [r for r in results if "indented" in r.name]
        self.assertEqual(len(warned), 1)
        # v8: the indented-lines finding is an advisory NOTICE; it
        # never raises the exit code.
        self.assertEqual(warned[0].status, "NOTICE")
        comp = memory_doctor.compute_overflow(
            text, self.config, self.root, TODAY
        )
        self.assertTrue(any("indented" in w for w in comp.warnings))


    # -- v8: lock identity is kind + value + PID namespace -------------------
    def test_lock_with_different_env_kind_is_never_recovered(self):
        # A lock written by an environment of a different *kind*
        # (here a platform-kind identifier, as the Windows host
        # would write) on the same host name: the owner may be
        # alive in that environment, so the lock is never recovered
        # automatically -- even with a dead-looking PID.  (v7
        # recovered any same-host lock whose identifier differed,
        # which let a WSL process steal a live Windows lock.)
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text(
            json.dumps({
                "pid": 999999,
                "hostname": memory_doctor.socket.gethostname(),
                "env": "platform:win32|"
                       + memory_doctor.socket.gethostname(),
                "created_at": "2026-12-09T00:00:00",
            }),
            encoding="utf-8",
        )
        lock = memory_doctor.FileLock(lock_path)
        self.assertFalse(lock._remove_if_stale())
        self.assertTrue(lock_path.exists())
        with self.assertRaises(memory_doctor.AbortError):
            lock.acquire()

    def test_lock_from_other_pid_namespace_is_never_recovered(self):
        # Same host, same boot ID, but a different PID namespace
        # (a container or a sibling WSL distribution): the recorded
        # PID cannot be verified from here, so the lock is not
        # recovered on the strength of a PID check.
        kind, boot_id = memory_doctor._environment_kind_value()
        self.assertEqual(kind, "boot_id")
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text(
            json.dumps({
                "pid": 999999,
                "hostname": memory_doctor.socket.gethostname(),
                "env": f"boot_id:{boot_id}|pidns:999999999",
                "created_at": "2026-12-09T00:00:00",
            }),
            encoding="utf-8",
        )
        lock = memory_doctor.FileLock(lock_path)
        self.assertFalse(lock._remove_if_stale())
        self.assertTrue(lock_path.exists())

    # -- v8: legacy references ------------------------------------------------
    def test_v6_style_reference_is_legacy_normalized_and_migrates(self):
        # A v6-style reference: no hv: field, and the recorded
        # sha256 is the *normalized* hash.  The block carries
        # trailing whitespace, so the raw hash differs.  v7 read
        # this as version 1 (raw) and reported BROKEN; v8 reports
        # it as LEGACY (normalized), which is not an integrity
        # failure, and rehash migrates it to the hv:2 form.
        # v8.1: the LEGACY_NORMALIZED reading requires provenance --
        # a v6-format moves record for the item proves the recorded
        # value is the normalized hash (without a record, the same
        # state is LEGACY_AMBIGUOUS instead; see
        # test_legacy_reference_without_record_is_ambiguous).
        block_text = "移出された項目の全文です。行末に空白があります。  \n次の行です。"
        item_id = "ovf-ddddddddddd1"
        norm = memory_doctor.content_hash_for(block_text)
        self.assertNotEqual(norm, memory_doctor.raw_hash_for(block_text))
        self.write_detail_block(self.detail_path, item_id, block_text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} sha256:{norm} -->\n"
            )
        sidecar = {
            "tool": "memory-doctor",
            "version": 6,
            "status": "applied",
            "memory_file": str(self.memory_path),
            "detail_file": str(self.detail_path),
            "item_ids": [item_id],
            "items": [{"id": item_id, "item_sha256": norm}],
            "memory_sha256_after": memory_doctor.sha256_hex(
                self.memory_path.read_bytes()
            ),
        }
        (self.root / "MEMORY.md.bak-v6.moves.json").write_text(
            json.dumps(sidecar, ensure_ascii=False), encoding="utf-8"
        )
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertNotIn("BROKEN", statuses)
        legacy = [r for r in results if r.status == "LEGACY"]
        self.assertEqual(len(legacy), 1)
        self.assertIn("raw 0, normalized 1", legacy[0].name)
        self.assertNotEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_INTEGRITY,
        )
        # The migration needs no --accept-edits: the block still
        # verifies under one of the legacy hash's meanings.
        done = memory_doctor.run_rehash(
            self.config, self.root, yes=True, now=NOW
        )
        self.assertEqual(done.rehashed, [item_id])
        new_text = self.memory_path.read_text(encoding="utf-8")
        self.assertIn(f"memory-doctor-ref: {item_id} hv:2 raw:", new_text)
        results = memory_doctor.run_check(self.config, self.root)
        self.assertNotIn("LEGACY", {r.status for r in results})
        self.assertNotIn("BROKEN", {r.status for r in results})

    # -- v8: rehash safety ------------------------------------------------------
    def test_rehash_refuses_truncated_broken_block(self):
        plan_path, plan = self.make_plan()
        memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        first_id = plan["items"][0]["id"]
        detail_text = self.detail_path.read_text(encoding="utf-8")
        # Cut the tail off the first block: it now matches neither
        # hash, and it is shorter than the original.
        detail_text = detail_text.replace(
            "同じ問題の背景、関係者、試した方法、失敗した方法、"
            "残っている確認事項をすべて記録する。",
            "",
            1,
        )
        self.detail_path.write_text(detail_text, encoding="utf-8")
        statuses = {r.status for r in memory_doctor.run_check(self.config, self.root)}
        self.assertIn("BROKEN", statuses)
        # Without the flag: reported as needing --accept-edits.
        plain = memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW
        )
        self.assertIn(first_id, plain.rehash_needs_accept)
        self.assertNotIn(first_id, plain.rehashed)
        # With the flag but without --force: refused, because the
        # current text is shorter than the original (a suspected
        # truncation).  The diff is still shown.
        careful = memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW,
            accept_edits=True,
        )
        self.assertIn(first_id, careful.rehash_refused)
        self.assertNotIn(first_id, careful.rehashed)
        self.assertIn(first_id, careful.rehash_diffs)
        # With --force as well, a plan can be written and executed.
        rehash_plan_path = self.root / "rehash-plan.json"
        forced = memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW,
            accept_edits=True, force=True,
            output_path=rehash_plan_path,
        )
        self.assertIn(first_id, forced.rehashed)
        done = memory_doctor.run_rehash(
            self.config, self.root, yes=True, now=NOW,
            accept_edits=True, force=True,
            plan_path=rehash_plan_path,
        )
        self.assertIn(first_id, done.rehashed)
        results = memory_doctor.run_check(self.config, self.root)
        self.assertNotIn("BROKEN", {r.status for r in results})

    def test_rehash_refuses_broken_without_original(self):
        # A BROKEN reference whose original text exists nowhere
        # (no apply ever ran, so there is no backup): even
        # --accept-edits refuses it -- there is nothing trustworthy
        # to compare the current text against.
        block_text = "現在の詳細テキストです。元の文章はどこにも残っていません。"
        item_id = "ovf-ddddddddddd2"
        self.write_detail_block(self.detail_path, item_id, block_text)
        wrong_raw = memory_doctor.raw_hash_for("別の文章です。")
        wrong_norm = memory_doctor.content_hash_for("別の文章です。")
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} hv:2 "
                f"raw:{wrong_raw} norm:{wrong_norm} -->\n"
            )
        report = memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW,
            accept_edits=True,
        )
        self.assertIn(item_id, report.rehash_refused)
        self.assertNotIn(item_id, report.rehashed)

    def test_rehash_does_not_touch_duplicates(self):
        # --rehash is an exclusive mode: it re-anchors references
        # and does not run the standard repair work (here, duplicate
        # removal) alongside.
        # (v8.1 rewrite: the pre-v8.1 version manufactured its
        # "duplicates" by restoring the pre-apply memory file,
        # which also removed every reference -- so there was never
        # a NORMALIZED_ONLY reference to re-anchor.  This version
        # builds the real state: one duplicate block whose text is
        # back in the memory file, and one genuinely
        # NORMALIZED_ONLY reference.)
        plan_path, plan = self.make_plan()
        memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        first_id, second_id = (entry["id"] for entry in plan["items"])
        items = {
            item.item_id: item
            for item in memory_doctor.all_items(
                memory_doctor.parse_sections(MEMORY_TEXT)
            )
        }
        # The second item's full text goes back into the memory
        # file by hand: its detail block is now a duplicate.
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(f"- {items[second_id].text}\n")
        # The first block gains trailing whitespace: its reference
        # is now NORMALIZED_ONLY.
        detail_text = self.detail_path.read_text(encoding="utf-8")
        detail_text = detail_text.replace(
            "残っている確認事項をすべて記録する。",
            "残っている確認事項をすべて記録する。  ",
            1,
        )
        self.detail_path.write_text(detail_text, encoding="utf-8")
        statuses = {
            r.status for r in memory_doctor.run_check(self.config, self.root)
        }
        self.assertIn("NORMALIZED_ONLY", statuses)
        self.assertIn("DUPLICATE", statuses)
        # v8.1: re-anchoring a NORMALIZED_ONLY reference requires a
        # reviewed plan, so the run goes through --output first.
        rehash_plan_path = self.root / "rehash-plan.json"
        code = memory_doctor.main(
            ["--config", str(self.config_path), "repair",
             "--rehash", "--output", str(rehash_plan_path)]
        )
        self.assertEqual(code, memory_doctor.EXIT_INTEGRITY)
        code = memory_doctor.main(
            ["--config", str(self.config_path), "repair",
             "--rehash", "--yes", "--plan", str(rehash_plan_path)]
        )
        self.assertEqual(code, memory_doctor.EXIT_INTEGRITY)
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertNotIn("NORMALIZED_ONLY", statuses)
        self.assertIn("DUPLICATE", statuses)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertEqual(
            sorted(blocks),
            sorted(entry["id"] for entry in plan["items"]),
        )

    # -- v8: unlock guard ---------------------------------------------------------
    def test_unlock_refuses_live_lock_and_force_removes(self):
        lock_path = self.root / ".memory-doctor.lock"
        lock_path.write_text(
            json.dumps({
                "pid": memory_doctor.os.getpid(),
                "hostname": memory_doctor.socket.gethostname(),
                "env": memory_doctor.environment_id(),
                "created_at": "2026-12-09T00:00:00",
            }),
            encoding="utf-8",
        )
        result = memory_doctor.run_unlock(self.config, self.root, yes=True)
        self.assertIsNotNone(result["refused"])
        self.assertFalse(result["removed"])
        self.assertTrue(lock_path.exists())
        code = memory_doctor.main(
            ["--config", str(self.config_path), "unlock", "--yes"]
        )
        self.assertEqual(code, memory_doctor.EXIT_ABORTED)
        self.assertTrue(lock_path.exists())
        result = memory_doctor.run_unlock(
            self.config, self.root, yes=True, force=True
        )
        self.assertTrue(result["removed"])
        self.assertFalse(lock_path.exists())

    # -- v8: destructive repair requires a plan -----------------------------------
    def test_destructive_repair_requires_plan(self):
        orphan_id = self.append_foreign_orphan()
        # Give the orphan an exact spare copy in a second detail
        # file, so a purge would have something to delete.
        foreign_text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 外部だけの項目：この文章は本体ファイルのどこにも書かれていない、詳細ファイルだけに存在する文章です。長さも十分に確保して、孤立ブロックとして扱われることを確認します。追加の文章を重ねて分量を増やします。\n"
        )
        items = memory_doctor.all_items(
            memory_doctor.parse_sections(foreign_text)
        )
        second = self.root / "overflow" / "second_detail.md"
        memory_doctor.append_to_detail(
            second, self.memory_path, items, TODAY, NOW
        )
        with self.assertRaises(memory_doctor.PlanRequiredError):
            memory_doctor.run_repair(
                self.config, self.root, yes=True, now=NOW,
                purge_orphans=True,
            )
        code = memory_doctor.main(
            ["--config", str(self.config_path), "repair",
             "--yes", "--purge-orphans"]
        )
        self.assertEqual(code, memory_doctor.EXIT_ERROR)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertIn(orphan_id, blocks)

    def test_repair_plan_detects_memory_edit(self):
        plan = self.make_duplicate_state()
        repair_plan_path = self.root / "repair-plan.json"
        memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            output_path=repair_plan_path,
        )
        # Editing the memory file after the plan (a file the plan
        # was based on, not itself a removal target) aborts the
        # execution: the plan pins every file the decision used.
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 計画の後に足した項目\n")
        edited = self.memory_path.read_bytes()
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_repair(
                self.config, self.root, yes=True, now=NOW,
                plan_path=repair_plan_path,
            )
        self.assertEqual(self.memory_path.read_bytes(), edited)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertEqual(
            sorted(blocks),
            sorted(entry["id"] for entry in plan["items"]),
        )

    # -- v8: close-journal -----------------------------------------------------------
    def test_close_journal_closes_unknown_journal(self):
        _first_id, _second_id, second_file = self.make_partial_repair()
        with second_file.open("a", encoding="utf-8") as handle:
            handle.write("手で書き換えた行\n")
        dry = memory_doctor.run_close_journal(
            self.config, self.root, yes=False, now=NOW
        )
        self.assertEqual(dry.journal_unknown, [str(second_file)])
        self.assertTrue(dry.journal_close_details)
        self.assertFalse(dry.journal_closed)
        done = memory_doctor.run_close_journal(
            self.config, self.root, yes=True, now=NOW
        )
        self.assertTrue(done.journal_closed)
        # The unknown file was backed up before the journal closed.
        self.assertTrue(
            list(self.root.glob("*.pre-close-journal-*"))
        )
        journal = json.loads(
            (self.root / ".repair-journal.json").read_text(encoding="utf-8")
        )
        self.assertEqual(journal["status"], "closed_manually")
        results = memory_doctor.run_check(self.config, self.root)
        self.assertNotIn("REPAIR_JOURNAL", {r.status for r in results})

    # -- v8: archive round trip and idempotency ---------------------------------------
    def test_archive_unarchive_roundtrip(self):
        orphan_id = self.append_foreign_orphan()
        report = self.repair_yes(archive_orphans=True)
        self.assertEqual(report.archived_orphans, [orphan_id])
        entries = memory_doctor.run_list_archived(self.config, self.root)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["id"], orphan_id)
        self.assertTrue(entries[0]["present"])
        # Dry-run unarchive reports but does not move anything.
        dry = memory_doctor.run_unarchive(
            self.config, self.root, orphan_id, yes=False, now=NOW
        )
        self.assertEqual(dry.unarchived, [orphan_id])
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertNotIn(orphan_id, blocks)
        # The real unarchive puts the block back and drops the
        # index entry.
        done = memory_doctor.run_unarchive(
            self.config, self.root, orphan_id, yes=True, now=NOW
        )
        self.assertEqual(done.unarchived, [orphan_id])
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertIn(orphan_id, blocks)
        self.assertEqual(
            memory_doctor.run_list_archived(self.config, self.root), []
        )

    def test_archive_reexecution_does_not_archive_twice(self):
        orphan_id = self.append_foreign_orphan()
        self.repair_yes(archive_orphans=True)
        archive_dir = self.root / "memory-doctor-archive"
        archive_files = sorted(archive_dir.glob("archived-orphans-*.md"))
        self.assertEqual(len(archive_files), 1)
        # Simulate an interrupted archive: the block is back in the
        # detail file (as if its removal never happened) while the
        # archive already holds it.  Re-running the archive must
        # not write a second copy.
        text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 外部だけの項目：この文章は本体ファイルのどこにも書かれていない、詳細ファイルだけに存在する文章です。長さも十分に確保して、孤立ブロックとして扱われることを確認します。追加の文章を重ねて分量を増やします。\n"
        )
        items = memory_doctor.all_items(memory_doctor.parse_sections(text))
        memory_doctor.append_to_detail(
            self.detail_path, self.memory_path, items, TODAY, NOW
        )
        report = self.repair_yes(archive_orphans=True)
        self.assertEqual(report.archived_orphans, [orphan_id])
        self.assertEqual(
            sorted(archive_dir.glob("archived-orphans-*.md")),
            archive_files,
        )
        entries = memory_doctor.run_list_archived(self.config, self.root)
        self.assertEqual(len(entries), 1)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertNotIn(orphan_id, blocks)

    # -- v8: legacy moves-record fallback ----------------------------------------------
    def test_sidecar_legacy_hash_fallback_completes_record(self):
        plan_path, plan = self.make_plan()
        sidecar_path = self.crash_after_replace(plan_path)
        # Rewrite the record in the v6 style: no hash_version, and
        # each item carries only the normalized hash.  Then change
        # one block's bytes in a normalization-only way (trailing
        # whitespace): the raw hash no longer matches, the
        # normalized one still does.
        data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        data.pop("hash_version", None)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        for entry in data["items"]:
            entry.pop("item_raw_sha256", None)
            entry.pop("hash_version", None)
            entry["item_sha256"] = memory_doctor.content_hash_for(
                blocks[entry["id"]]
            )
        sidecar_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        detail_text = self.detail_path.read_text(encoding="utf-8")
        detail_text = detail_text.replace(
            "残っている確認事項をすべて記録する。",
            "残っている確認事項をすべて記録する。  ",
            1,
        )
        self.detail_path.write_text(detail_text, encoding="utf-8")
        report = memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW
        )
        expected = sorted(entry["id"] for entry in plan["items"])
        self.assertEqual(sorted(report.resolved_unapplied), expected)
        data = json.loads(sidecar_path.read_text(encoding="utf-8"))
        self.assertEqual(data["status"], "applied")
        # Negative control: a block whose text really changed
        # matches neither hash, so its record is not completed.
        sidecar2 = self.root / "MEMORY.md.bak-20260101-000000.moves.json"
        block_id = plan["items"][0]["id"]
        sidecar2.write_text(
            json.dumps({
                "tool": "memory-doctor",
                "memory_file": str(self.memory_path),
                "detail_file": str(self.detail_path),
                "backup_file": str(self.root / "MEMORY.md.bak-20260101-000000"),
                "item_ids": [block_id],
                "items": [{
                    "id": block_id,
                    "item_sha256": memory_doctor.content_hash_for(
                        "まったく違う文章です。"
                    ),
                }],
                "memory_sha256_before": "0" * 64,
                "memory_sha256_after": None,
                "memory_sha256_after_planned":
                    memory_doctor.sha256_hex(self.memory_path.read_bytes()),
                "status": "prepared",
            }),
            encoding="utf-8",
        )
        report = memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW
        )
        self.assertIn(block_id, report.unresolved)
        data2 = json.loads(sidecar2.read_text(encoding="utf-8"))
        self.assertTrue(memory_doctor.sidecar_is_pending(data2))


    # -- v8.1: purge decides on the post-deletion state -------------------------
    def test_purge_group_keeps_one_copy_when_copies_are_the_only_copies(self):
        # Two orphan blocks with the *same* full text and no copy
        # anywhere else: deciding each deletion against the
        # pre-deletion state would remove both and lose the text.
        # The group rule keeps one candidate (the last in item-ID
        # order) and reports it as kept.
        text = (
            "まったく同じ全文を持つ孤立ブロックです。外部には写しが"
            "一切ありません。文章を重ねて分量を確保します。"
        )
        first = self.root / "overflow" / "a_detail.md"
        second = self.root / "overflow" / "b_detail.md"
        self.write_detail_block(first, "ovf-eeeeeeeeeee1", text)
        self.write_detail_block(second, "ovf-eeeeeeeeeee2", text)
        # The kept/purged split is a planning decision: it is on
        # the dry-run report (a plan execution reports only what it
        # removed).
        dry = memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW, purge_orphans=True
        )
        self.assertEqual(dry.purged_orphans, ["ovf-eeeeeeeeeee1"])
        self.assertIn("ovf-eeeeeeeeeee2", dry.kept_orphans)
        report = self.repair_yes(purge_orphans=True)
        self.assertEqual(report.purged_orphans, ["ovf-eeeeeeeeeee1"])
        self.assertNotIn(
            "ovf-eeeeeeeeeee1",
            memory_doctor.parse_detail_blocks(first.read_text(encoding="utf-8")),
        )
        self.assertIn(
            "ovf-eeeeeeeeeee2",
            memory_doctor.parse_detail_blocks(second.read_text(encoding="utf-8")),
        )

    def test_purge_group_purges_all_when_copy_outside_set(self):
        # The same pair, but the full text also sits in the memory
        # file (a copy outside the candidate set): both candidates
        # may go.
        text = (
            "まったく同じ全文を持つ孤立ブロックです。本体ファイルにも"
            "写しがあります。文章を重ねて分量を確保します。"
        )
        first = self.root / "overflow" / "a_detail.md"
        second = self.root / "overflow" / "b_detail.md"
        self.write_detail_block(first, "ovf-eeeeeeeeeee1", text)
        self.write_detail_block(second, "ovf-eeeeeeeeeee2", text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(f"\n{text}\n")
        report = self.repair_yes(purge_orphans=True)
        self.assertEqual(
            sorted(report.purged_orphans),
            ["ovf-eeeeeeeeeee1", "ovf-eeeeeeeeeee2"],
        )
        self.assertEqual(
            memory_doctor.parse_detail_blocks(first.read_text(encoding="utf-8")),
            {},
        )
        self.assertEqual(
            memory_doctor.parse_detail_blocks(second.read_text(encoding="utf-8")),
            {},
        )

    # -- v8.1: close-journal audit ----------------------------------------------
    def test_close_journal_leaves_audit_notice(self):
        # A hand-written unfinished journal whose one file matches
        # neither recorded hash: unknown.
        target = self.root / "overflow" / "plain.md"
        target.write_text("ただのファイルです。\n", encoding="utf-8")
        journal = {
            "tool": "memory-doctor",
            "kind": "repair-journal",
            "version": memory_doctor.PLAN_VERSION,
            "operation": "repair",
            "operation_id": "test-operation-1",
            "status": "in_progress",
            "memory_file": str(self.memory_path),
            "files": [
                {
                    "path": str(target),
                    "sha256_before": "0" * 64,
                    "sha256_after_planned": "1" * 64,
                    "item_ids": [],
                    "status": "pending",
                }
            ],
            "sidecars": [],
        }
        journal_path = self.root / ".repair-journal.json"
        journal_path.write_text(
            json.dumps(journal, ensure_ascii=False), encoding="utf-8"
        )
        results = memory_doctor.run_check(self.config, self.root)
        self.assertIn("REPAIR_JOURNAL", {r.status for r in results})
        self.assertEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_INTEGRITY,
        )
        done = memory_doctor.run_close_journal(
            self.config, self.root, yes=True, now=NOW
        )
        self.assertTrue(done.journal_closed)
        audit_path = self.root / ".repair-journal-audit.json"
        self.assertTrue(audit_path.is_file())
        audit = json.loads(audit_path.read_text(encoding="utf-8"))
        self.assertEqual(len(audit["entries"]), 1)
        self.assertEqual(audit["entries"][0]["status"], "CLOSED_UNRESOLVED")
        self.assertEqual(audit["entries"][0]["journal_id"], "test-operation-1")
        # After the close, the integrity finding is gone (exit code
        # is no longer 6), but the acceptance stays visible as a
        # NOTICE from the audit trail.
        results = memory_doctor.run_check(self.config, self.root)
        self.assertNotIn("REPAIR_JOURNAL", {r.status for r in results})
        self.assertNotEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_INTEGRITY,
        )
        notices = [
            r for r in results
            if r.status == "NOTICE" and "CLOSED_UNRESOLVED" in r.name
        ]
        self.assertEqual(len(notices), 1)

    # -- v8.1: LEGACY provenance ---------------------------------------------------
    def test_legacy_reference_without_record_is_ambiguous(self):
        # The same state as the v6 test but with *no* moves record:
        # the recorded value matches only after normalization, and
        # nothing proves which hash form it is.  That is reported
        # as LEGACY_AMBIGUOUS (a warning), not as a verification.
        block_text = "移出された項目の全文です。行末に空白があります。  \n次の行です。"
        item_id = "ovf-ddddddddddd3"
        norm = memory_doctor.content_hash_for(block_text)
        self.write_detail_block(self.detail_path, item_id, block_text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} sha256:{norm} -->\n"
            )
        results = memory_doctor.run_check(self.config, self.root)
        statuses = {r.status for r in results}
        self.assertIn("LEGACY_AMBIGUOUS", statuses)
        self.assertNotIn("LEGACY", statuses)
        self.assertNotIn("BROKEN", statuses)
        self.assertEqual(
            memory_doctor.check_exit_code(results),
            memory_doctor.EXIT_WARNING,
        )

    # -- v8.1: archive persistence is verified before removal ----------------------
    def test_archive_write_failure_keeps_detail_block(self):
        orphan_id = self.append_foreign_orphan()
        original_write = memory_doctor.atomic_write_private

        def flaky_write(path, data):
            name = Path(path).name
            if name.startswith("archived-orphans-") and name.endswith(".md"):
                raise OSError("simulated archive write failure")
            return original_write(path, data)

        plan_path = self.root / "repair-plan.json"
        memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            archive_orphans=True, output_path=plan_path,
        )
        with mock.patch.object(
            memory_doctor, "atomic_write_private", side_effect=flaky_write
        ):
            with self.assertRaises(memory_doctor.PartialRepairError):
                memory_doctor.run_repair(
                    self.config, self.root, yes=True, now=NOW,
                    archive_orphans=True, plan_path=plan_path,
                )
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertIn(orphan_id, blocks)

    # -- v8.1: rehash history and plan requirement ----------------------------------
    def make_normalized_only_state(self):
        plan_path, plan = self.make_plan()
        report = memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        first_id = plan["items"][0]["id"]
        detail_text = self.detail_path.read_text(encoding="utf-8")
        detail_text = detail_text.replace(
            "残っている確認事項をすべて記録する。",
            "残っている確認事項をすべて記録する。  ",
            1,
        )
        self.detail_path.write_text(detail_text, encoding="utf-8")
        sidecar_path = Path(str(report.backup_path) + ".moves.json")
        return first_id, sidecar_path

    def test_normalized_only_rehash_requires_plan(self):
        first_id, _sidecar = self.make_normalized_only_state()
        with self.assertRaises(memory_doctor.PlanRequiredError):
            memory_doctor.run_rehash(
                self.config, self.root, yes=True, now=NOW
            )
        # Nothing was re-anchored.
        results = memory_doctor.run_check(self.config, self.root)
        self.assertIn("NORMALIZED_ONLY", {r.status for r in results})

    def test_rehash_records_history_in_moves_record(self):
        first_id, sidecar_path = self.make_normalized_only_state()
        before = json.loads(sidecar_path.read_text(encoding="utf-8"))
        entry_before = next(
            entry for entry in before["items"] if entry["id"] == first_id
        )
        block_text = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )[first_id]
        plan_path = self.root / "rehash-plan.json"
        memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW,
            output_path=plan_path,
        )
        done = memory_doctor.run_rehash(
            self.config, self.root, yes=True, now=NOW,
            plan_path=plan_path,
        )
        self.assertIn(first_id, done.rehashed)
        after = json.loads(sidecar_path.read_text(encoding="utf-8"))
        entry = next(
            entry for entry in after["items"] if entry["id"] == first_id
        )
        # Current fields moved to the block's current hashes...
        self.assertEqual(
            entry["item_raw_sha256"], memory_doctor.raw_hash_for(block_text)
        )
        self.assertEqual(
            entry["item_sha256"], memory_doctor.content_hash_for(block_text)
        )
        # ...and the old values survive in the appended history.
        history = entry["rehash_history"]
        self.assertEqual(len(history), 1)
        self.assertEqual(
            history[0]["previous_raw_sha256"],
            entry_before["item_raw_sha256"],
        )
        self.assertEqual(
            history[0]["previous_normalized_sha256"],
            entry_before["item_sha256"],
        )
        self.assertEqual(
            history[0]["new_raw_sha256"], entry["item_raw_sha256"]
        )
        self.assertEqual(history[0]["reason"], "normalized_only")
        self.assertFalse(history[0]["original_unavailable"])

    # -- v8.1: unarchive verifies the archived text ----------------------------------
    def test_unarchive_refuses_when_archive_text_edited(self):
        orphan_id = self.append_foreign_orphan()
        self.repair_yes(archive_orphans=True)
        archive_dir = self.root / "memory-doctor-archive"
        archive_file = next(archive_dir.glob("archived-orphans-*.md"))
        text = archive_file.read_text(encoding="utf-8")
        # Edit the block *body* (the heading line also carries the
        # item's opening words, so target a body-only phrase).
        archive_file.write_text(
            text.replace(
                "詳細ファイルだけに存在する文章です",
                "詳細ファイルだけに存在する文章です（改ざん）",
                1,
            ),
            encoding="utf-8",
        )
        report = memory_doctor.run_unarchive(
            self.config, self.root, orphan_id, yes=True, now=NOW
        )
        self.assertEqual(report.unarchived, [])
        self.assertIn(orphan_id, report.unresolved)
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertNotIn(orphan_id, blocks)
        self.assertEqual(
            len(memory_doctor.run_list_archived(self.config, self.root)), 1
        )

    # -- v8.1: item IDs use the full heading path --------------------------------------
    def test_same_heading_under_different_parents_get_distinct_ids(self):
        item = (
            "- 同じ見出しの下の項目：親見出しだけが違います。説明文を"
            "長く書いて分量を確保します。追加の説明を重ねておきます。"
        )
        text = (
            "# 文書\n\n## 親A\n\n### 事業\n"
            f"{item}\n\n## 親B\n\n### 事業\n{item}\n"
        )
        items = memory_doctor.all_items(memory_doctor.parse_sections(text))
        self.assertEqual(len(items), 2)
        self.assertNotEqual(items[0].item_id, items[1].item_id)
        self.assertEqual(items[0].section_path, ["文書", "親A", "事業"])
        self.assertEqual(items[1].section_path, ["文書", "親B", "事業"])

    # -- v8.1: restore --confirm-diff ----------------------------------------------------
    def test_restore_force_requires_confirm_diff(self):
        plan_path, _plan = self.make_plan()
        original_bytes = self.memory_path.read_bytes()
        report = memory_doctor.run_apply(
            self.config, self.root, plan_path, yes=True, now=NOW
        )
        backup_path = Path(report.backup_path)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write("- 後から足した新しい決定\n")
        edited = self.memory_path.read_bytes()
        dry = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW, force=True
        )
        self.assertIsNotNone(dry.diff_digest)
        # No digest: refused.
        with self.assertRaises(memory_doctor.RestoreConflictError):
            memory_doctor.run_restore(
                self.config, self.root, backup_path, now=NOW,
                force=True, yes=True,
            )
        # A different digest: refused.
        with self.assertRaises(memory_doctor.RestoreConflictError):
            memory_doctor.run_restore(
                self.config, self.root, backup_path, now=NOW,
                force=True, yes=True, confirm_diff="0" * 64,
            )
        self.assertEqual(self.memory_path.read_bytes(), edited)
        # The exact digest: the restore runs.
        done = memory_doctor.run_restore(
            self.config, self.root, backup_path, now=NOW,
            force=True, yes=True, confirm_diff=dry.diff_digest,
        )
        self.assertEqual(done.status, "restored")
        self.assertEqual(self.memory_path.read_bytes(), original_bytes)

    # -- v8.1: BROKEN without an original has a forced exit ------------------------------
    def test_rehash_broken_without_original_with_force(self):
        block_text = "現在の詳細テキストです。元の文章はどこにも残っていません。"
        item_id = "ovf-ddddddddddd4"
        self.write_detail_block(self.detail_path, item_id, block_text)
        wrong_raw = memory_doctor.raw_hash_for("別の文章です。")
        wrong_norm = memory_doctor.content_hash_for("別の文章です。")
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} hv:2 "
                f"raw:{wrong_raw} norm:{wrong_norm} -->\n"
            )
        # --accept-edits alone still refuses (see the v8 test); the
        # exit is --accept-edits --force together, via a plan.
        plan_path = self.root / "rehash-plan.json"
        dry = memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW,
            accept_edits=True, force=True, output_path=plan_path,
        )
        self.assertIn(item_id, dry.rehashed)
        self.assertIn(item_id, dry.rehash_unverifiable)
        done = memory_doctor.run_rehash(
            self.config, self.root, yes=True, now=NOW,
            accept_edits=True, force=True, plan_path=plan_path,
        )
        self.assertIn(item_id, done.rehashed)
        self.assertIn(item_id, done.rehash_unverifiable)
        results = memory_doctor.run_check(self.config, self.root)
        self.assertNotIn("BROKEN", {r.status for r in results})

    # -- v8.2: the archive index is written before blocks are removed --------------
    def test_archive_index_failure_keeps_detail_block(self):
        # The index entries for a detail file are written *before*
        # its blocks are removed: if the index write fails, the
        # run stops with the detail file completely untouched (the
        # reverse order could leave blocks deleted with no index
        # entry pointing at their archive copies).
        orphan_id = self.append_foreign_orphan()
        plan_path = self.root / "repair-plan.json"
        memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            archive_orphans=True, output_path=plan_path,
        )
        original_write_index = memory_doctor.write_archive_index

        def failing_write_index(archive_dir, index):
            raise OSError("simulated index write failure")

        with mock.patch.object(
            memory_doctor,
            "write_archive_index",
            side_effect=failing_write_index,
        ):
            with self.assertRaises(memory_doctor.PartialRepairError):
                memory_doctor.run_repair(
                    self.config, self.root, yes=True, now=NOW,
                    archive_orphans=True, plan_path=plan_path,
                )
        self.assertIs(
            memory_doctor.write_archive_index, original_write_index
        )
        blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertIn(orphan_id, blocks)

    def test_archive_reuse_requires_raw_match_and_repoints_index(self):
        # An archived copy whose text was edited afterwards no
        # longer counts as "already archived": when the block has
        # to be archived again, it is written into a new archive
        # file and the index entry is repointed at the fresh copy.
        orphan_id = self.append_foreign_orphan()
        self.repair_yes(archive_orphans=True)
        archive_dir = self.root / "memory-doctor-archive"
        first_files = sorted(archive_dir.glob("archived-orphans-*.md"))
        self.assertEqual(len(first_files), 1)
        edited = first_files[0].read_text(encoding="utf-8").replace(
            "詳細ファイルだけに存在する文章です",
            "詳細ファイルだけに存在する文章です（改ざん）",
            1,
        )
        first_files[0].write_text(edited, encoding="utf-8")
        # The block is back in the detail file (as if its removal
        # never happened), with its original text.
        foreign_text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 外部だけの項目：この文章は本体ファイルのどこにも書かれていない、詳細ファイルだけに存在する文章です。長さも十分に確保して、孤立ブロックとして扱われることを確認します。追加の文章を重ねて分量を増やします。\n"
        )
        items = memory_doctor.all_items(
            memory_doctor.parse_sections(foreign_text)
        )
        memory_doctor.append_to_detail(
            self.detail_path, self.memory_path, items, TODAY, NOW
        )
        detail_blocks = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        report = self.repair_yes(archive_orphans=True)
        self.assertEqual(report.archived_orphans, [orphan_id])
        archive_files = sorted(archive_dir.glob("archived-orphans-*.md"))
        self.assertEqual(len(archive_files), 2)
        new_file = Path(report.archived_file)
        self.assertIn(new_file, archive_files)
        new_blocks = memory_doctor.parse_detail_blocks(
            new_file.read_text(encoding="utf-8")
        )
        self.assertEqual(
            memory_doctor.raw_hash_for(new_blocks[orphan_id]),
            memory_doctor.raw_hash_for(detail_blocks[orphan_id]),
        )
        entries = memory_doctor.run_list_archived(self.config, self.root)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["archive_file"], str(new_file))
        # And the repointed index makes unarchive restore the
        # verified text, not the edited stale copy.
        done = memory_doctor.run_unarchive(
            self.config, self.root, orphan_id, yes=True, now=NOW
        )
        self.assertEqual(done.unarchived, [orphan_id])
        restored = memory_doctor.parse_detail_blocks(
            self.detail_path.read_text(encoding="utf-8")
        )
        self.assertEqual(
            memory_doctor.raw_hash_for(restored[orphan_id]),
            memory_doctor.raw_hash_for(detail_blocks[orphan_id]),
        )

    # -- v8.2: close-journal writes the audit entry before closing ----------------
    def test_close_journal_audit_survives_journal_write_failure(self):
        target = self.root / "overflow" / "plain.md"
        target.write_text("ただのファイルです。\n", encoding="utf-8")
        journal = {
            "tool": "memory-doctor",
            "kind": "repair-journal",
            "version": memory_doctor.PLAN_VERSION,
            "operation": "repair",
            "operation_id": "test-operation-2",
            "status": "in_progress",
            "memory_file": str(self.memory_path),
            "files": [
                {
                    "path": str(target),
                    "sha256_before": "0" * 64,
                    "sha256_after_planned": "1" * 64,
                    "item_ids": [],
                    "status": "pending",
                }
            ],
            "sidecars": [],
        }
        journal_path = self.root / ".repair-journal.json"
        journal_path.write_text(
            json.dumps(journal, ensure_ascii=False), encoding="utf-8"
        )

        def failing_write(path, data):
            raise OSError("simulated journal write failure")

        with mock.patch.object(
            memory_doctor,
            "write_repair_journal",
            side_effect=failing_write,
        ):
            with self.assertRaises(OSError):
                memory_doctor.run_close_journal(
                    self.config, self.root, yes=True, now=NOW
                )
        # The journal is still open (not closed)...
        journal_after = json.loads(
            journal_path.read_text(encoding="utf-8")
        )
        self.assertEqual(journal_after["status"], "in_progress")
        # ...but the acceptance is already on record.
        audit_path = self.root / ".repair-journal-audit.json"
        audit = json.loads(audit_path.read_text(encoding="utf-8"))
        self.assertEqual(len(audit["entries"]), 1)
        self.assertEqual(
            audit["entries"][0]["journal_id"], "test-operation-2"
        )
        # Re-running finishes the close without recording the
        # acceptance a second time.
        done = memory_doctor.run_close_journal(
            self.config, self.root, yes=True, now=NOW
        )
        self.assertTrue(done.journal_closed)
        audit = json.loads(audit_path.read_text(encoding="utf-8"))
        self.assertEqual(len(audit["entries"]), 1)

    # -- v8.2: append_to_detail requires an exact (raw) match ----------------------
    def test_apply_stops_when_detail_block_matches_only_normalized(self):
        text = (
            "# MEMORY.md\n\n## 事業\n"
            "- 外部だけの項目：この文章は本体ファイルのどこにも書かれていない、詳細ファイルだけに存在する文章です。長さも十分に確保して、孤立ブロックとして扱われることを確認します。追加の文章を重ねて分量を増やします。\n"
        )
        items = memory_doctor.all_items(
            memory_doctor.parse_sections(text)
        )
        memory_doctor.append_to_detail(
            self.detail_path, self.memory_path, items, TODAY, NOW
        )
        # A normalization-only difference in the existing block
        # (trailing whitespace at the end of the block's last
        # line): the block must not be treated as moved, and apply
        # stops before touching the memory file.
        detail_text = self.detail_path.read_text(encoding="utf-8")
        detail_text = detail_text.replace(
            "追加の文章を重ねて分量を増やします。",
            "追加の文章を重ねて分量を増やします。  ",
            1,
        )
        self.detail_path.write_text(detail_text, encoding="utf-8")
        memory_before = self.memory_path.read_bytes()
        with self.assertRaises(OSError) as caught:
            memory_doctor.append_to_detail(
                self.detail_path, self.memory_path, items, TODAY, NOW
            )
        self.assertIn("only after normalization", str(caught.exception))
        self.assertIn("rehash", str(caught.exception))
        self.assertEqual(self.memory_path.read_bytes(), memory_before)

    # -- v8.2: the purge decision is re-verified at execution time ------------------
    def test_purge_revalidation_keeps_candidate_when_outside_copy_vanishes(self):
        text = (
            "まったく同じ全文を持つ孤立ブロックです。第三のファイルに"
            "参照つきの写しがあります。文章を重ねて分量を確保します。"
        )
        first = self.root / "overflow" / "a_detail.md"
        second = self.root / "overflow" / "b_detail.md"
        third = self.root / "overflow" / "c_detail.md"
        self.write_detail_block(first, "ovf-eeeeeeeeeee1", text)
        self.write_detail_block(second, "ovf-eeeeeeeeeee2", text)
        self.write_detail_block(third, "ovf-eeeeeeeeeee3", text)
        raw = memory_doctor.raw_hash_for(text)
        norm = memory_doctor.content_hash_for(text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                "- 題名（詳細: overflow/c_detail.md#ovf-eeeeeeeeeee3）"
                f"<!-- memory-doctor-ref: ovf-eeeeeeeeeee3 hv:2 "
                f"raw:{raw} norm:{norm} -->\n"
            )
        # At plan time the referenced copy in the third file is an
        # outside copy, so both candidates may be purged.
        plan_path = self.root / "repair-plan.json"
        dry = memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            purge_orphans=True, output_path=plan_path,
        )
        self.assertEqual(
            sorted(dry.purged_orphans),
            ["ovf-eeeeeeeeeee1", "ovf-eeeeeeeeeee2"],
        )
        # The outside copy disappears after the plan was made.
        # The third file is not a plan target, so the plan itself
        # still verifies -- but executing it as-is would delete
        # the text's last copies.
        third.write_text(
            "# memory detail — memory-doctor\n", encoding="utf-8"
        )
        report = memory_doctor.run_repair(
            self.config, self.root, yes=True, now=NOW,
            purge_orphans=True, plan_path=plan_path,
        )
        self.assertEqual(report.purged_orphans, ["ovf-eeeeeeeeeee1"])
        self.assertIn("ovf-eeeeeeeeeee2", report.kept_orphans)
        self.assertNotIn(
            "ovf-eeeeeeeeeee1",
            memory_doctor.parse_detail_blocks(
                first.read_text(encoding="utf-8")
            ),
        )
        self.assertIn(
            "ovf-eeeeeeeeeee2",
            memory_doctor.parse_detail_blocks(
                second.read_text(encoding="utf-8")
            ),
        )

    # -- v8.2: strict sidecar matching ------------------------------------------------
    def test_sidecar_entry_matches_strict_requires_raw(self):
        block_text = "行末に空白のある文章です。  \n次の行です。"
        legacy_normalized = {
            "id": "ovf-eeeeeeeeeee9",
            "item_sha256": memory_doctor.content_hash_for(block_text),
        }
        # Tolerant (default): the legacy fallback accepts the
        # normalized hash.  Strict: only a raw match counts.
        self.assertTrue(
            memory_doctor.sidecar_entry_matches(
                legacy_normalized, block_text
            )
        )
        self.assertFalse(
            memory_doctor.sidecar_entry_matches(
                legacy_normalized, block_text, strict=True
            )
        )
        legacy_raw = {
            "id": "ovf-eeeeeeeeeee9",
            "item_sha256": memory_doctor.raw_hash_for(block_text),
        }
        self.assertTrue(
            memory_doctor.sidecar_entry_matches(
                legacy_raw, block_text, strict=True
            )
        )
        # An entry with no hash at all cannot prove raw identity.
        self.assertFalse(
            memory_doctor.sidecar_entry_matches(
                {"id": "ovf-eeeeeeeeeee9"}, block_text, strict=True
            )
        )
        self.assertTrue(
            memory_doctor.sidecar_entry_matches(
                {"id": "ovf-eeeeeeeeeee9"}, block_text
            )
        )

    # -- v8.2: a record-less BROKEN rehash leaves a history file -----------------------
    def test_rehash_without_record_leaves_history_file(self):
        block_text = "現在の詳細テキストです。元の文章はどこにも残っていません。"
        item_id = "ovf-ddddddddddd5"
        self.write_detail_block(self.detail_path, item_id, block_text)
        wrong_raw = memory_doctor.raw_hash_for("別の文章です。")
        wrong_norm = memory_doctor.content_hash_for("別の文章です。")
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- 題名（詳細: overflow/memory_detail_2026-12-09.md#{item_id}）"
                f"<!-- memory-doctor-ref: {item_id} hv:2 "
                f"raw:{wrong_raw} norm:{wrong_norm} -->\n"
            )
        plan_path = self.root / "rehash-plan.json"
        memory_doctor.run_rehash(
            self.config, self.root, yes=False, now=NOW,
            accept_edits=True, force=True, output_path=plan_path,
        )
        done = memory_doctor.run_rehash(
            self.config, self.root, yes=True, now=NOW,
            accept_edits=True, force=True, plan_path=plan_path,
        )
        self.assertIn(item_id, done.rehashed)
        history_path = self.root / ".memory-doctor-rehash-history.json"
        self.assertTrue(history_path.is_file())
        self.assertEqual(
            history_path.stat().st_mode & 0o777, 0o600
        )
        self.assertEqual(done.rehash_history_path, str(history_path))
        history = json.loads(history_path.read_text(encoding="utf-8"))
        self.assertEqual(len(history["entries"]), 1)
        entry = history["entries"][0]
        self.assertEqual(entry["id"], item_id)
        self.assertEqual(entry["previous_raw_sha256"], wrong_raw)
        self.assertEqual(entry["previous_normalized_sha256"], wrong_norm)
        self.assertEqual(
            entry["new_raw_sha256"],
            memory_doctor.raw_hash_for(block_text),
        )
        self.assertEqual(entry["reason"], "broken")
        self.assertTrue(entry["original_unavailable"])
        self.assertIn(item_id, entry["reference_line"])

    # -- v8.2: repair re-checks for symlinks at write time ------------------------------
    def test_repair_refuses_detail_file_swapped_for_symlink(self):
        text = (
            "まったく同じ全文を持つ孤立ブロックです。本体ファイルにも"
            "写しがあります。文章を重ねて分量を確保します。"
        )
        target_detail = self.root / "overflow" / "a_detail.md"
        self.write_detail_block(target_detail, "ovf-eeeeeeeeeee1", text)
        with self.memory_path.open("a", encoding="utf-8") as handle:
            handle.write(f"\n{text}\n")
        plan_path = self.root / "repair-plan.json"
        memory_doctor.run_repair(
            self.config, self.root, yes=False, now=NOW,
            purge_orphans=True, output_path=plan_path,
        )
        # After the plan, the detail file is swapped for a symlink
        # to a file with identical content (so the plan itself
        # still verifies).  The write-time re-check must stop the
        # run before anything is written through the link.
        original_content = target_detail.read_text(encoding="utf-8")
        elsewhere = self.root / "elsewhere.md"
        elsewhere.write_text(original_content, encoding="utf-8")
        target_detail.unlink()
        target_detail.symlink_to(elsewhere)
        with self.assertRaises(memory_doctor.PartialRepairError):
            memory_doctor.run_repair(
                self.config, self.root, yes=True, now=NOW,
                purge_orphans=True, plan_path=plan_path,
            )
        self.assertTrue(target_detail.is_symlink())
        self.assertEqual(
            elsewhere.read_text(encoding="utf-8"), original_content
        )
        self.assertIn(
            "ovf-eeeeeeeeeee1",
            memory_doctor.parse_detail_blocks(original_content),
        )

    # -- v8.1: overlapping dedicated folders are refused -----------------------------------
    def test_overlapping_directories_refused(self):
        # Archive directory == configured backup directory.
        config = copy.deepcopy(self.config)
        config["archive_directory"] = "backups"
        config["apply"] = {"backup_directory": "backups"}
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_repair(config, self.root, yes=True, now=NOW)
        # Overflow directory inside the archive directory.
        config2 = copy.deepcopy(self.config)
        config2["overflow_directory"] = "memory-doctor-archive/sub"
        with self.assertRaises(memory_doctor.AbortError):
            memory_doctor.run_repair(config2, self.root, yes=True, now=NOW)

    # -- 1.2.0: version display and update-check -----------------------------------
    def test_version_flag(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            with self.assertRaises(SystemExit) as caught:
                memory_doctor.main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn(memory_doctor.TOOL_VERSION, buffer.getvalue())
        self.assertEqual(memory_doctor.TOOL_VERSION, "1.2.0")

    def test_check_json_and_plan_carry_tool_version(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            memory_doctor.main(
                ["--config", str(self.config_path), "check", "--json"]
            )
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["tool_version"], "1.2.0")
        self.assertEqual(payload["version"], memory_doctor.PLAN_VERSION)
        _plan_path, plan = self.make_plan()
        self.assertEqual(plan["tool_version"], "1.2.0")
        self.assertEqual(plan["plan_version"], memory_doctor.PLAN_VERSION)

    def test_update_mode_defaults_and_validation(self):
        self.assertEqual(memory_doctor.update_mode({}), "notify")
        self.assertEqual(
            memory_doctor.update_mode({"update": {"mode": "auto"}}), "auto"
        )
        self.assertEqual(
            memory_doctor.update_mode({"update": {"mode": "off"}}), "off"
        )
        self.assertEqual(memory_doctor.update_mode({"update": {}}), "notify")
        with self.assertRaises(ValueError):
            memory_doctor.update_mode({"update": {"mode": "sometimes"}})
        with self.assertRaises(ValueError):
            memory_doctor.update_mode({"update": "auto"})
        # Through load_config, an invalid mode is a configuration
        # error, and the CLI surfaces it as exit code 2.
        bad_path = self.root / "bad-config.json"
        bad_path.write_text(
            json.dumps({"update": {"mode": "sometimes"}}), encoding="utf-8"
        )
        with self.assertRaises(ValueError):
            memory_doctor.load_config(bad_path)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = memory_doctor.main(
                ["--config", str(bad_path), "update-check"]
            )
        self.assertEqual(code, memory_doctor.EXIT_ERROR)
        self.assertIn("update.mode", stderr.getvalue())

    def test_version_comparison(self):
        self.assertTrue(memory_doctor.version_is_newer("1.2.1", "1.2.0"))
        self.assertTrue(memory_doctor.version_is_newer("v1.3", "1.2.9"))
        self.assertTrue(memory_doctor.version_is_newer("2.0.0", "1.9.9"))
        self.assertFalse(memory_doctor.version_is_newer("1.2.0", "1.2.0"))
        self.assertFalse(memory_doctor.version_is_newer("1.2", "1.2.0"))
        self.assertFalse(memory_doctor.version_is_newer("1.9.9", "1.10.0"))
        self.assertEqual(memory_doctor.parse_version("v0.10.2"), (0, 10, 2))
        with self.assertRaises(ValueError):
            memory_doctor.parse_version("latest")
        with self.assertRaises(ValueError):
            memory_doctor.parse_version("1.2.x")

    def _release(self, tag):
        return {
            "tag_name": tag,
            "html_url": f"https://example.invalid/releases/{tag}",
            "assets": [],
        }

    def test_update_check_off_never_fetches(self):
        def forbidden_fetch():
            raise AssertionError("fetch must not be called in off mode")

        report = memory_doctor.run_update_check(
            {"update": {"mode": "off"}}, fetch_latest=forbidden_fetch
        )
        self.assertEqual(report["status"], "disabled")
        self.assertEqual(report["mode"], "off")

    def test_update_check_notify_reports_available(self):
        def forbidden_download(url):
            raise AssertionError("notify mode must not download")

        report = memory_doctor.run_update_check(
            {"update": {"mode": "notify"}},
            fetch_latest=lambda: self._release("v9.9.9"),
            download=forbidden_download,
        )
        self.assertEqual(report["status"], "update_available")
        self.assertEqual(report["latest_version"], "9.9.9")
        self.assertIn("9.9.9", report["release_url"])

    def test_update_check_up_to_date(self):
        tag = f"v{memory_doctor.TOOL_VERSION}"
        report = memory_doctor.run_update_check(
            {}, fetch_latest=lambda: self._release(tag)
        )
        self.assertEqual(report["status"], "up_to_date")
        self.assertEqual(report["mode"], "notify")  # default mode

    def test_update_check_fetch_failure_is_error(self):
        def failing_fetch():
            raise OSError("network unreachable")

        report = memory_doctor.run_update_check(
            {}, fetch_latest=failing_fetch
        )
        self.assertEqual(report["status"], "error")
        self.assertIn("network unreachable", report["message"])

    def _auto_target(self):
        target = self.root / "memory_doctor.py"
        target.write_text(
            f'TOOL_VERSION = "{memory_doctor.TOOL_VERSION}"\n# old build\n',
            encoding="utf-8",
        )
        return target

    def test_update_check_auto_installs_verified_download(self):
        target = self._auto_target()
        new_source = 'TOOL_VERSION = "9.9.9"\n\n\ndef placeholder():\n    return 1\n'
        seen_urls = []

        def fake_download(url):
            seen_urls.append(url)
            return new_source.encode("utf-8")

        report = memory_doctor.run_update_check(
            {"update": {"mode": "auto"}},
            fetch_latest=lambda: self._release("v9.9.9"),
            download=fake_download,
            target_path=target,
        )
        self.assertEqual(report["status"], "updated")
        self.assertEqual(
            target.read_text(encoding="utf-8"), new_source
        )
        backup = self.root / f"memory_doctor.py.bak-{memory_doctor.TOOL_VERSION}"
        self.assertTrue(backup.is_file())
        self.assertIn("# old build", backup.read_text(encoding="utf-8"))
        self.assertEqual(
            report["installed_sha256"],
            memory_doctor.sha256_hex(new_source.encode("utf-8")),
        )
        # No asset attached -> the raw file at the tag is the source.
        self.assertIn("v9.9.9", seen_urls[0])

    def test_update_check_auto_prefers_release_asset(self):
        target = self._auto_target()
        release = self._release("v9.9.9")
        release["assets"] = [
            {
                "name": "memory_doctor.py",
                "browser_download_url": "https://example.invalid/dl/memory_doctor.py",
            }
        ]
        new_source = 'TOOL_VERSION = "9.9.9"\n'
        seen_urls = []

        def fake_download(url):
            seen_urls.append(url)
            return new_source.encode("utf-8")

        report = memory_doctor.run_update_check(
            {"update": {"mode": "auto"}},
            fetch_latest=lambda: release,
            download=fake_download,
            target_path=target,
        )
        self.assertEqual(report["status"], "updated")
        self.assertEqual(
            seen_urls, ["https://example.invalid/dl/memory_doctor.py"]
        )

    def test_update_check_auto_aborts_on_version_mismatch(self):
        target = self._auto_target()
        before = target.read_bytes()
        wrong_source = 'TOOL_VERSION = "8.8.8"\n'
        report = memory_doctor.run_update_check(
            {"update": {"mode": "auto"}},
            fetch_latest=lambda: self._release("v9.9.9"),
            download=lambda url: wrong_source.encode("utf-8"),
            target_path=target,
        )
        self.assertEqual(report["status"], "aborted")
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(
            list(self.root.glob("memory_doctor.py.bak-*")), []
        )

    def test_update_check_auto_aborts_on_syntax_error(self):
        target = self._auto_target()
        before = target.read_bytes()
        broken = 'TOOL_VERSION = "9.9.9"\ndef broken(:\n'
        report = memory_doctor.run_update_check(
            {"update": {"mode": "auto"}},
            fetch_latest=lambda: self._release("v9.9.9"),
            download=lambda url: broken.encode("utf-8"),
            target_path=target,
        )
        self.assertEqual(report["status"], "aborted")
        self.assertIn("syntax", report["message"])
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(
            list(self.root.glob("memory_doctor.py.bak-*")), []
        )

    def test_update_check_cli_notify(self):
        with mock.patch.object(
            memory_doctor,
            "fetch_latest_release",
            lambda: self._release("v9.9.9"),
        ):
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = memory_doctor.main(
                    ["--config", str(self.config_path), "update-check"]
                )
        self.assertEqual(code, memory_doctor.EXIT_OK)
        output = buffer.getvalue()
        self.assertIn("9.9.9", output)
        self.assertIn("notify", output)


if __name__ == "__main__":
    unittest.main()
