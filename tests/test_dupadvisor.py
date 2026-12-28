import json
import os
import tempfile
import unittest
from pathlib import Path

from dupadvisor.classify import (
    _classify_unique,
    agent_summary,
    build_bundles,
    build_candidates,
    choose_keeper,
    find_extracted_installers,
    find_superseded,
    is_template_group,
)
from dupadvisor.commands import delete_commands
from dupadvisor.integrity import annotate_integrity, check_media
from dupadvisor.llm import algorithmic_advice, ask_llm, choose_default, discover_models
from dupadvisor.scanner import FileEntry, find_duplicates, walk_files
from dupadvisor.server import AppState, execute_delete


def make_tree(files: dict[str, bytes]) -> Path:
    root = Path(tempfile.mkdtemp())
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


class ScannerTests(unittest.TestCase):
    def test_finds_exact_duplicates_only(self):
        root = make_tree(
            {
                "a.bin": b"same-content",
                "sub/b.bin": b"same-content",
                "c.bin": b"diff-content!",
                "unique.txt": b"x",
            }
        )
        groups = find_duplicates(walk_files([str(root)]))
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].reclaimable, len(b"same-content"))
        self.assertEqual(len(groups[0].files), 2)

    def test_same_size_different_content_is_not_duplicate(self):
        root = make_tree({"a.bin": b"AAAA", "b.bin": b"BBBB"})
        self.assertEqual(find_duplicates(walk_files([str(root)])), [])

    def test_symlink_skipped(self):
        root = make_tree({"real.txt": b"data"})
        try:
            os.symlink(root / "real.txt", root / "link.txt")
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertEqual(len(walk_files([str(root)])), 1)

    def test_hash_cache_survives_second_scan(self):
        root = make_tree({"a.bin": b"cached", "b.bin": b"cached"})
        cache: dict = {}
        first = find_duplicates(walk_files([str(root)]), cache=cache)
        self.assertEqual(len(first), 1)
        self.assertTrue(cache)
        second = find_duplicates(walk_files([str(root)]), cache=cache)
        self.assertEqual([g.sha256 for g in first], [g.sha256 for g in second])

    def test_parallel_walk_matches_sequential(self):
        root = make_tree(
            {
                "top.txt": b"t",
                "d1/a.bin": b"1",
                "d1/deep/b.bin": b"2",
                "d2/c.bin": b"3",
                ".git/ignored.bin": b"x",
                "d3/node_modules/pkg.js": b"y",
            }
        )
        seq = walk_files([str(root)], workers=1)
        par = walk_files([str(root)], workers=8)
        self.assertEqual([e.path for e in seq], [e.path for e in par])
        self.assertEqual(len(par), 4)  # .git and node_modules invisible in both

    def test_sample_cache_avoids_rereading_files(self):
        root = make_tree({"a.bin": b"same", "b.bin": b"same"})
        entries = walk_files([str(root)])
        cache: dict = {}
        self.assertEqual(len(find_duplicates(entries, cache=cache)), 1)
        for entry in entries:  # files gone: any re-read would fail
            Path(entry.path).unlink()
        groups = find_duplicates(entries, cache=cache)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0].files), 2)


class ClassifierTests(unittest.TestCase):
    def test_duplicate_extras_low_and_keeper_excluded(self):
        root = make_tree({"a/x.bin": b"dup", "b/y.bin": b"dup"})
        entries = walk_files([str(root)])
        cands = build_candidates(entries, find_duplicates(entries))
        self.assertEqual(len(cands), 1)
        self.assertEqual((cands[0].kind, cands[0].risk), ("duplicate", "low"))

    def test_fresh_document_is_not_a_candidate(self):
        root = make_tree({"report.docx": b"important"})
        cands = build_candidates(walk_files([str(root)]), [])
        self.assertEqual(cands, [])

    def test_system_path_is_forbidden_not_candidate(self):
        root = make_tree({"Windows/pagefile.sys": b"x"})
        # is_system_path checks absolute system roots; simulate via classify helper path
        from dupadvisor.classify import _classify_unique
        from dupadvisor.scanner import FileEntry

        cand = _classify_unique(FileEntry(str(root / "Windows/pagefile.sys"), 1, 0, ".sys"))
        self.assertEqual(cand.risk, "forbidden")

    def test_keeper_prefers_most_recent(self):
        from dupadvisor.scanner import FileEntry

        older = FileEntry("/x/old.bin", 1, 100, ".bin")
        newer = FileEntry("/x/new.bin", 1, 200, ".bin")
        hidden_newer = FileEntry("/x/.newer", 1, 300, ".bin")
        self.assertIs(choose_keeper([older, newer]), newer)
        self.assertIs(choose_keeper([older, hidden_newer]), hidden_newer)
        # Tie on mtime: visible beats hidden, then shortest path.
        tied = [FileEntry("/x/.h", 1, 5, ""), FileEntry("/x/v", 1, 5, "")]
        self.assertEqual(choose_keeper(tied).path, "/x/v")


def _entry(path: str, size: int = 10, age_days: float = 10.0) -> FileEntry:
    import time

    return FileEntry(
        path, size, int(time.time_ns() - age_days * 86400e9), Path(path).suffix.lower()
    )


class IntegrityTests(unittest.TestCase):
    def test_valid_jpeg_ok_truncated_corrupt(self):
        root = make_tree(
            {
                "ok.jpg": b"\xff\xd8\xff\xe0\x00\x04ab\xff\xda\xff\xd9",
                "bad.jpg": b"\xff\xd8\xff\xe0\x00\x04ab",
            }
        )
        self.assertEqual(check_media(root / "ok.jpg").status, "ok")
        self.assertEqual(check_media(root / "bad.jpg").status, "corrupt")

    def test_png_bad_crc_and_mp4_missing_moov(self):
        import struct
        import zlib

        chunk = struct.pack(">I", 13) + b"IHDR" + b"\x00" * 13
        good = struct.pack(">I", zlib.crc32(b"IHDR" + b"\x00" * 13) & 0xFFFFFFFF)
        root = make_tree(
            {
                "ok.png": b"\x89PNG\r\n\x1a\n"
                + chunk
                + good
                + struct.pack(">I", 0)
                + b"IEND"
                + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF),
                "bad.png": b"\x89PNG\r\n\x1a\n" + chunk + struct.pack(">I", 0),
                "no-moov.mp4": struct.pack(">I", 8) + b"ftyp" + struct.pack(">I", 8) + b"mdat",
            }
        )
        self.assertEqual(check_media(root / "ok.png").status, "ok")
        self.assertEqual(check_media(root / "bad.png").status, "corrupt")
        self.assertEqual(check_media(root / "no-moov.mp4").status, "corrupt")

    def test_non_media_and_missing_are_unknown(self):
        root = make_tree({"a.txt": b"hi"})
        self.assertEqual(check_media(root / "a.txt").status, "unknown")
        self.assertEqual(check_media(root / "nope.jpg").status, "unknown")

    def test_corrupt_duplicate_group_flags_candidate(self):
        root = make_tree({"a.jpg": b"\xff\xd8\xff\xda", "b.jpg": b"\xff\xd8\xff\xda"})
        entries = walk_files([str(root)])
        groups = annotate_integrity(find_duplicates(entries))
        self.assertEqual(groups[0].integrity, "corrupt")
        cands = build_candidates(entries, groups)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].integrity, "corrupt")
        self.assertIn("CORRUPT", cands[0].reason)


class AgentTests(unittest.TestCase):
    def test_agent_cache_low_auth_high_old_transcript_medium(self):
        cache = _classify_unique(_entry("/home/u/.codex/cache/x.json"))
        self.assertEqual((cache.kind, cache.risk), ("unique", "low"))
        auth = _classify_unique(_entry("/home/u/.codex/auth.json", age_days=200))
        self.assertEqual(auth.risk, "high")
        recent = _classify_unique(_entry("/home/u/.claude/projects/p/s.jsonl", age_days=5))
        self.assertEqual(recent.risk, "high")  # falls through: recent unique
        old = _classify_unique(_entry("/home/u/.claude/projects/p/s.jsonl", age_days=120))
        self.assertEqual(old.risk, "medium")
        wal = _classify_unique(_entry("/home/u/.codex/logs_2.sqlite-wal"))
        self.assertEqual(wal.risk, "medium")

    def test_agent_summary_counts_only_agent_paths(self):
        cands = [
            _classify_unique(_entry("/home/u/.codex/cache/x.json")),
            _classify_unique(_entry("/home/u/docs/old.pdf", age_days=300)),
        ]
        summary = agent_summary(cands)
        self.assertEqual(summary["candidates"], 1)
        self.assertEqual(summary["by_risk"], {"low": 1})


class GeneratedAndInstallerTests(unittest.TestCase):
    def test_appimage_medium_when_recent_low_when_old(self):
        recent = _classify_unique(
            _entry("/home/u/Downloads/Pi-Desktop-0.2.3.AppImage", age_days=15)
        )
        self.assertEqual(recent.risk, "medium")
        old = _classify_unique(_entry("/home/u/Downloads/Pi-Desktop-0.2.3.AppImage", age_days=90))
        self.assertEqual(old.risk, "low")

    def test_generated_dirs_low_and_medium(self):
        cache = _classify_unique(_entry("/home/u/work/cache/dl/pkg.bin"))
        self.assertEqual(cache.risk, "low")
        extracted = _classify_unique(_entry("/home/u/work/extract/squashfs-root/pi-desktop"))
        self.assertEqual(extracted.risk, "low")
        dist = _classify_unique(_entry("/home/u/proj/dist/bundle.js"))
        self.assertEqual(dist.risk, "medium")

    def test_backup_and_hash_leftovers_are_temp(self):
        self.assertEqual(_classify_unique(_entry("/home/u/notes.txt~")).risk, "low")
        self.assertEqual(_classify_unique(_entry("/home/u/notes.docx#")).risk, "low")


class SupersededAndExtractedTests(unittest.TestCase):
    def test_superseded_flags_only_older_versions(self):
        old = _entry("/home/u/a/Pi-Desktop-0.2.3-alpha.AppImage", age_days=20)
        new = _entry("/home/u/b/Pi-Desktop-0.2.4-alpha.AppImage", age_days=10)
        result = find_superseded([old, new])
        self.assertEqual(result, {old.path: new.path})
        self.assertEqual(find_superseded([new]), {})
        self.assertEqual(find_superseded([old, _entry("/home/u/a/Foo-1.0.zip")]), {})

    def test_superseded_requires_installer_extension(self):
        old = _entry("/home/u/a/blinker-1.9.0.dist-info/RECORD", age_days=20)
        new = _entry("/home/u/a/blinker-2.0.0.dist-info/RECORD", age_days=10)
        self.assertEqual(find_superseded([old, new]), {})

    def test_extracted_installer_flagged(self):
        app = _entry("/home/u/work/Foo-1.2.3.AppImage", age_days=10)
        tree = _entry("/home/u/work/squashfs-root/foo", age_days=10)
        self.assertEqual(find_extracted_installers([app, tree]), {app.path})
        self.assertEqual(find_extracted_installers([app]), set())


class CommandTests(unittest.TestCase):
    def test_quoting(self):
        cmds = delete_commands(["/tmp/it's a file.txt"])
        self.assertIn("'\\''", cmds["posix"])
        self.assertIn("it''s", cmds["powershell"])
        self.assertEqual(delete_commands([]), {"posix": "", "powershell": ""})


def _dup_group(paths: dict[str, int]) -> list:
    """Build one DuplicateGroup from {path: size} (mtime increasing)."""
    from dupadvisor.scanner import DuplicateGroup

    files = []
    for i, (path, size) in enumerate(sorted(paths.items())):
        files.append(
            FileEntry(path=path, size=size, mtime_ns=1_000_000 + i, ext=Path(path).suffix.lower())
        )
    return [DuplicateGroup(sha256="ab" * 32, size=next(iter(paths.values())), files=files)]


class TemplateAndMinSizeTests(unittest.TestCase):
    def test_session_spanning_group_is_template_medium(self):
        paths = {
            "/x/Codex/2026-12-13/sess-a/work/repo/app.py": 500,
            "/x/Codex/2026-12-21/sess-b/work/repo/app.py": 500,
        }
        group = _dup_group(paths)
        self.assertTrue(is_template_group(group[0].files))
        entries = group[0].files
        cands = build_candidates(entries, group)
        self.assertEqual(len(cands), 1)  # only the extra; keeper excluded
        self.assertEqual(cands[0].risk, "medium")
        self.assertTrue(cands[0].template)
        self.assertTrue(cands[0].reason.startswith("Template/session copy"))

    def test_sibling_instance_same_suffix_is_template(self):
        paths = {"/x/a/repo/mod.py": 100, "/x/b/repo/mod.py": 100}
        self.assertTrue(is_template_group(_dup_group(paths)[0].files))

    def test_plain_duplicate_stays_low(self):
        paths = {"/x/one.bin": 100, "/x/two.bin": 100}
        group = _dup_group(paths)
        self.assertFalse(is_template_group(group[0].files))
        cands = build_candidates(group[0].files, group)
        self.assertEqual(cands[0].risk, "low")
        self.assertFalse(cands[0].template)

    def test_min_size_excludes_small_candidates(self):
        paths = {"/x/a/big.bin": 200_000, "/x/b/big.bin": 200_000, "/x/c/tiny.log": 100}
        # DuplicateGroup built directly; unique tiny.log classified by rules.
        entries = [
            FileEntry(path=p, size=s, mtime_ns=1_000_000, ext=Path(p).suffix.lower())
            for p, s in paths.items()
        ]
        group = _dup_group({"/x/a/big.bin": 200_000, "/x/b/big.bin": 200_000})
        cands = build_candidates(entries, group, min_size=1024 * 1024)
        self.assertEqual(cands, [])
        cands_small = build_candidates(entries, group, min_size=0)
        self.assertTrue(any(c.path.endswith("tiny.log") for c in cands_small))

    def test_min_size_applies_to_duplicate_extras(self):
        paths = {"/x/a/small.bin": 10, "/x/b/small.bin": 10}
        group = _dup_group(paths)
        self.assertEqual(build_candidates(group[0].files, group, min_size=100), [])


class BundleTests(unittest.TestCase):
    def test_directory_bundle_threshold_and_synthetic(self):
        from dupadvisor.classify import Candidate

        def cand(path, size, kind="duplicate", risk="low", reason="dup"):
            return Candidate(
                path=path, size=size, ext=".bin", age_days=1.0, kind=kind, risk=risk, reason=reason
            )

        cands = [
            cand("/x/dir/a.bin", 100),
            cand("/x/dir/b.bin", 100),
            cand("/x/dir/c.bin", 100),
            cand("/y/d.bin", 100),  # singleton dir: no directory bundle
            cand(
                "/z/old-1.0.zip",
                100,
                kind="unique",
                risk="medium",
                reason="Superseded by newer version: /z/old-2.0.zip",
            ),
            cand("/w/keep.bin", 100, kind="unique", risk="high"),
        ]
        bundles = build_bundles(cands, min_bundle_files=3)
        dir_bundle = next(b for b in bundles if b["id"] == "dir:/x/dir")
        self.assertEqual(dir_bundle["count"], 3)
        self.assertEqual(dir_bundle["bytes"], 300)
        self.assertFalse(any(b["id"] == "dir:/y" for b in bundles))
        synthetic = next(b for b in bundles if b["id"] == "all-low-duplicates")
        self.assertEqual(synthetic["count"], 4)  # 3 in /x/dir + 1 in /y
        superseded = next(b for b in bundles if b["id"] == "superseded")
        self.assertEqual(superseded["paths"], ["/z/old-1.0.zip"])
        # Sorted largest first.
        self.assertEqual(bundles, sorted(bundles, key=lambda b: -b["bytes"]))


class LLMTests(unittest.TestCase):
    def _candidates(self):
        root = make_tree({"a.bin": b"dup", "b.bin": b"dup"})
        entries = walk_files([str(root)])
        return build_candidates(entries, find_duplicates(entries))

    def test_llm_cannot_advise_unknown_path_or_raise_risk(self):
        cands = self._candidates()

        def fake(payload, base, key, timeout):
            content = json.dumps(
                [
                    {"path": cands[0].path, "action": "delete", "reason": "ok", "confidence": 2},
                    {"path": "/etc/passwd", "action": "delete", "reason": "no", "confidence": 1},
                ]
            )
            return {"choices": [{"message": {"content": content}}]}

        advice, error = ask_llm(cands, model="fake", transport=fake, only_ambiguous=False)
        self.assertIsNone(error)
        self.assertEqual(len(advice), len(cands))
        self.assertNotIn("/etc/passwd", {a.path for a in advice})
        self.assertTrue(all(a.confidence <= 1.0 for a in advice))

    def test_unreachable_llm_falls_back_to_algorithmic(self):
        def boom(*args):
            raise OSError("no server")

        advice, error = ask_llm(
            self._candidates(), model="fake", transport=boom, only_ambiguous=False
        )
        self.assertIn("unavailable", error)
        self.assertTrue(all(a.source == "algorithmic" for a in advice))

    def _mixed(self):
        from dupadvisor.classify import Candidate

        return [
            Candidate(
                path="/x/dup.bin",
                size=10,
                ext=".bin",
                age_days=1.0,
                kind="duplicate",
                risk="low",
                reason="dup",
                reclaimable=10,
                sha256="ab" * 32,
                keeper="/x/orig.bin",
            ),
            Candidate(
                path="/x/old.mp4",
                size=10,
                ext=".mp4",
                age_days=400.0,
                kind="unique",
                risk="medium",
                reason="old media",
            ),
        ]

    def test_only_ambiguous_skips_low_risk(self):
        seen = []

        def fake(payload, base, key, timeout):
            seen.append(json.loads(payload["messages"][1]["content"]))
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                [
                                    {
                                        "path": "/x/old.mp4",
                                        "action": "keep",
                                        "reason": "ok",
                                        "confidence": 0.5,
                                    }
                                ]
                            )
                        }
                    }
                ]
            }

        advice, error = ask_llm(self._mixed(), model="fake", transport=fake, base_url="http://x")
        self.assertIsNone(error)
        self.assertEqual(
            seen,
            [
                [
                    {
                        "path": "/x/old.mp4",
                        "size_bytes": 10,
                        "ext": ".mp4",
                        "age_days": 400.0,
                        "kind": "unique",
                        "risk": "medium",
                        "keeper": None,
                        "template_copy": False,
                        "algorithmic_reason": "old media",
                    }
                ]
            ],
        )
        self.assertEqual({a.path: a.source for a in advice}["/x/dup.bin"], "algorithmic")

    def test_failed_batch_keeps_other_batches_and_reports_progress(self):
        calls = {"n": 0}

        def flaky(payload, base, key, timeout):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("boom")
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                [
                                    {
                                        "path": p["path"],
                                        "action": "keep",
                                        "reason": "ok",
                                        "confidence": 0.5,
                                    }
                                    for p in json.loads(payload["messages"][1]["content"])
                                ]
                            )
                        }
                    }
                ]
            }

        progress = []
        advice, error = ask_llm(
            self._mixed(),
            model="fake",
            base_url="http://x",
            transport=flaky,
            batch_size=1,
            workers=2,
            only_ambiguous=False,
            on_progress=lambda d, t: progress.append((d, t)),
        )
        self.assertEqual(progress[-1], (2, 2))
        self.assertIn("1/2", error)
        self.assertEqual({a.path for a in advice}, {"/x/dup.bin", "/x/old.mp4"})

    def test_algorithmic_advice_keeps_high_risk(self):
        advice = algorithmic_advice(self._candidates())
        self.assertEqual([a.action for a in advice], ["delete"])


class DiscoveryTests(unittest.TestCase):
    def test_parses_openai_models_with_load_state(self):
        def fake(url, timeout):
            return {
                "data": [
                    {
                        "id": "muse-glimmer-1.5-30b-96k",
                        "status": {"value": "loaded"},
                        "context_length": 98304,
                    },
                    {"id": "qwen-35b", "status": {"value": "unloaded"}},
                ]
            }

        models = discover_models("http://x/", get=fake)
        self.assertEqual(models[0]["loaded"], True)
        self.assertEqual(models[0]["context_length"], 98304)
        self.assertFalse(models[1]["loaded"])

    def test_ollama_tags_fallback(self):
        def fake(url, timeout):
            if url.endswith("/api/tags"):
                return {"models": [{"name": "llama3:8b"}]}
            raise OSError("nope")

        self.assertEqual(
            discover_models("http://x", get=fake),
            [{"id": "llama3:8b", "loaded": None, "context_length": None}],
        )

    def test_default_prefers_glimmer_even_unloaded(self):
        models = [
            {"id": "qwen-loaded", "loaded": True, "context_length": 999999},
            {"id": "muse-glimmer-1.5-30b-96k", "loaded": False, "context_length": 98304},
        ]
        self.assertEqual(choose_default(models), "muse-glimmer-1.5-30b-96k")

    def test_default_prefers_loaded_then_largest_context(self):
        models = [
            {"id": "a", "loaded": False, "context_length": 999999},
            {"id": "b", "loaded": True, "context_length": 100},
        ]
        self.assertEqual(choose_default(models), "b")
        self.assertIsNone(choose_default([]))


class DeleteGateTests(unittest.TestCase):
    def _state(self):
        root = make_tree(
            {
                "a.bin": b"dup1",
                "b.bin": b"dup1",
                "c.bin": b"dup2",
                "d.bin": b"dup2",
                "e.bin": b"other",
            }
        )
        state = AppState(cache_path=str(Path(root) / "cache.json"))
        state.roots = [str(root)]
        state.entries = walk_files([str(root)])
        state.groups = find_duplicates(state.entries)
        state.candidates = build_candidates(state.entries, state.groups)
        return state, root

    def test_single_low_duplicate_one_click(self):
        state, root = self._state()
        extra = state.candidates[0].path
        code, _ = execute_delete(state, [extra], confirm=False)
        self.assertEqual(code, 200)
        self.assertFalse(os.path.exists(extra))
        self.assertTrue(os.path.exists(root / "a.bin") or os.path.exists(root / "b.bin"))

    def test_bulk_requires_confirmation(self):
        state, _ = self._state()
        paths = [c.path for c in state.candidates]
        code, payload = execute_delete(state, paths, confirm=False)
        self.assertEqual(code, 409)
        self.assertEqual(payload["error"], "confirmation_required")

    def test_last_copy_requires_confirmation(self):
        state, _ = self._state()
        paths = [f.path for g in state.groups for f in g.files]
        code, _ = execute_delete(state, paths, confirm=False)
        self.assertEqual(code, 409)
        code, payload = execute_delete(state, paths, confirm=True)
        self.assertEqual(code, 200)
        self.assertTrue(all(r["ok"] for r in payload["results"]))

    def test_unknown_path_rejected(self):
        state, _ = self._state()
        code, _ = execute_delete(state, ["/tmp/not-scanned"], confirm=True)
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()
