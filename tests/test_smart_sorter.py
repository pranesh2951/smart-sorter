"""Unit tests for SmartSorter (stdlib unittest, zero external dependencies)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import smart_sorter as ss


class SmartSorterTests(unittest.TestCase):
    def test_sensitive_guardrail(self) -> None:
        self.assertEqual(ss.classify(Path("prod.env"))[0], "Sensitive_Keys")
        self.assertEqual(ss.classify(Path("server.pem"))[0], "Sensitive_Keys")
        self.assertEqual(ss.classify(Path("my_api_key_backup.txt"))[0], "Sensitive_Keys")
        self.assertFalse(ss.is_sensitive(Path("calculus_notes.pdf")))

    def test_keyword_and_extension_classification(self) -> None:
        self.assertEqual(ss.classify(Path("SIH2026_pitch_deck.pptx"))[0], "Hackathons")
        self.assertEqual(ss.classify(Path("zener_diode_lab.pdf"))[0], "Study/Electronics")
        self.assertEqual(ss.classify(Path("Pranesh_Resume_2027.pdf"))[0], "Career")
        self.assertEqual(ss.classify(Path("weather_2025.csv"))[0], "Datasets")
        self.assertEqual(ss.classify(Path("unknown_file.xyz"))[0], "Other")

    def test_unique_dest_collision_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "report.pdf").write_bytes(b"a")
            self.assertEqual(ss.unique_dest(root, "report.pdf"), root / "report_1.pdf")
            (root / "report_1.pdf").write_bytes(b"b")
            self.assertEqual(ss.unique_dest(root, "report.pdf"), root / "report_2.pdf")

    def test_apply_duplicate_and_undo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "downloads"
            root.mkdir()
            state_dir = Path(tmp) / "state"
            history_file = state_dir / "history.jsonl"

            src1 = root / "notes_python.pdf"
            src1.write_bytes(b"hello smart sorter")
            in_progress = root / "partial.crdownload"
            in_progress.write_bytes(b"downloading")

            with mock.patch.object(ss, "STATE_DIR", state_dir), mock.patch.object(
                ss, "HISTORY_FILE", history_file
            ):
                # Dry-run must not move anything
                moved_dry = ss.run_sort(root, apply=False, rescan=False, use_ai=False)
                self.assertEqual(moved_dry, 0)
                self.assertTrue(src1.exists())

                # Apply moves the PDF and ignores .crdownload
                moved_apply = ss.run_sort(root, apply=True, rescan=False, use_ai=False)
                self.assertEqual(moved_apply, 1)
                self.assertFalse(src1.exists())
                self.assertTrue((root / "Study/Programming" / "notes_python.pdf").exists())
                self.assertTrue(in_progress.exists())

                # Exact duplicate goes to _Review_Duplicates
                dup_src = root / "notes_python_copy.pdf"
                dup_src.write_bytes(b"hello smart sorter")
                moved_dup = ss.run_sort(root, apply=True, rescan=False, use_ai=False)
                self.assertEqual(moved_dup, 1)
                self.assertTrue((root / "_Review_Duplicates" / "notes_python_copy.pdf").exists())

                # Undo reverts the latest batch (the duplicate move)
                records = [
                    json.loads(line)
                    for line in history_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertEqual(len(records), 2)
                # Ensure unique batch ids if executed within the same second
                records[0]["batch_id"] = "batch_1"
                records[1]["batch_id"] = "batch_2"
                history_file.write_text(
                    "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
                )
                restored = ss.undo_last_batch()
                self.assertEqual(restored, 1)
                self.assertTrue(dup_src.exists())


if __name__ == "__main__":
    unittest.main()
