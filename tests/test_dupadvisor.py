import json
import os
import tempfile
import unittest
from pathlib import Path

from dupadvisor.classify import build_candidates, choose_keeper
from dupadvisor.commands import delete_commands
from dupadvisor.llm import algorithmic_advice, ask_llm, choose_default, discover_models
from dupadvisor.scanner import find_duplicates, walk_files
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


class CommandTests(unittest.TestCase):
    def test_quoting(self):
        cmds = delete_commands(["/tmp/it's a file.txt"])
        self.assertIn("'\\''", cmds["posix"])
        self.assertIn("it''s", cmds["powershell"])
        self.assertEqual(delete_commands([]), {"posix": "", "powershell": ""})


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
