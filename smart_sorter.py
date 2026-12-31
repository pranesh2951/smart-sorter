"""
SmartSorter - Local AI-Assisted File Organizer (Zero Cloud, Undo-Safe)

Tiers:
  1. Guardrails: skips active downloads (.crdownload/.part/.tmp), isolates sensitive
     files (.pem/.env/.key/*credentials*/*secret*/*password*) into Sensitive_Keys/.
  2. Exact SHA-256 duplicate check against destination -> moves exact dupes to
     _Review_Duplicates/ (never deletes anything).
  3. Fast keyword/domain classifier tailored for study, hackathons, datasets,
     career docs, books, scans, and installers.
  4. Optional local Ollama AI classification (--ai) using qwen3.5:2b for ambiguous files.

Usage:
  python smart_sorter.py               # Dry-run preview on Downloads root
  python smart_sorter.py --apply       # Apply moves on Downloads root
  python smart_sorter.py --rescan --apply   # Re-classify Downloads/PDFs, Documents, Data too
  python smart_sorter.py --ai --apply  # Use local Ollama (if running) for ambiguous files
  python smart_sorter.py --watch       # Continuously watch Downloads root (every 5s)
  python smart_sorter.py --undo        # Undo the most recent batch
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DOWNLOADS = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Downloads"
STATE_DIR = Path(__file__).resolve().parent
HISTORY_FILE = STATE_DIR / "history.jsonl"

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_MODEL = "qwen3.5:2b"

IGNORE_EXTS = {".crdownload", ".part", ".tmp", ".opdownload"}
SENSITIVE_EXTS = {".pem", ".key", ".env", ".pfx", ".p12", ".kdbx"}
SENSITIVE_WORDS = ("credential", "secret", "password", "private_key", "id_rsa", "api_key", "token")

# Ordered rules: first matching rule wins.
KEYWORD_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("Hackathons", (
        "sih2026", "sih ", "hackathon", "geoshield", "vanguard", "rainguard",
        "sentinel", "astra_health", "astra health", "trivora", "adithya", "pitch",
    )),
    ("Career", (
        "resume", "curriculum vitae", " cv ", "cover letter", "certificate",
        "offer letter", "internship", "portfolio", "linkedin",
    )),
    ("Books", (
        "how to win friends", "dale carnegie", "atomic habits", "textbook",
        "novel", "handbook", "ebook", "deep work",
    )),
    ("Study/Electronics", (
        "diode", "zener", "avalanche", "op.amf", "opamp", "op-amp", "op amp",
        "amplifier", "inverting", "summing", "cb,cc,ce", "cb cc ce", "transistor",
        "electronics", "mosfet", "bjt", "resistor", "capacitor", "circuit", "semiconductor",
    )),
    ("Study/Math", (
        "calculus", "maths", "mathematics", "algebra", "matrix", "matrices",
        "differential", "integral", "probability", "statistics", "trigonometry",
    )),
    ("Study/Programming", (
        "cprogramming", "programming", "python", "javascript", "java ", "algorithm",
        "data structure", "foundation_of_computing", "computing", "database", "sql",
        "compiler", "operating system", "machine learning", "neural",
    )),
    ("Study/Exam_QB", (
        "cia i", "cia ii", "qb", "question bank", "2 marks", "2marks", "13 mark",
        "unit 1", "unit 2", "unit 3", "unit 4", "unit 5", "exam", "syllabus", "notes",
    )),
    ("Scans", ("ace scanner", "camscanner", "scanned", "scan_")),
]

EXT_MAP: dict[str, str] = {
    ".exe": "Installers",
    ".msi": "Installers",
    ".msix": "Installers",
    ".appx": "Installers",
    ".zip": "Archives",
    ".7z": "Archives",
    ".rar": "Archives",
    ".tar": "Archives",
    ".gz": "Archives",
    ".csv": "Datasets",
    ".tsv": "Datasets",
    ".parquet": "Datasets",
    ".json": "Datasets",
    ".xlsx": "Datasets",
    ".png": "Images",
    ".jpg": "Images",
    ".jpeg": "Images",
    ".webp": "Images",
    ".gif": "Images",
    ".svg": "Images",
    ".mp4": "Videos",
    ".mkv": "Videos",
    ".webm": "Videos",
    ".mov": "Videos",
    ".mp3": "Audio",
    ".wav": "Audio",
    ".m4a": "Audio",
    ".flac": "Audio",
    ".html": "Web_Previews",
    ".htm": "Web_Previews",
    ".pdf": "Documents",
    ".docx": "Documents",
    ".doc": "Documents",
    ".pptx": "Documents",
    ".ppt": "Documents",
    ".txt": "Documents",
    ".md": "Documents",
    ".torrent": "Other",
}

ALLOWED_AI_CATEGORIES = [
    "Study/Electronics",
    "Study/Math",
    "Study/Programming",
    "Study/Exam_QB",
    "Hackathons",
    "Career",
    "Books",
    "Datasets",
    "Scans",
    "Web_Previews",
    "Documents",
    "Other",
]

RESCAN_SUBFOLDERS = ("PDFs", "Documents", "Data")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_sensitive(path: Path) -> bool:
    name_l = path.name.lower()
    if path.suffix.lower() in SENSITIVE_EXTS:
        return True
    return any(w in name_l for w in SENSITIVE_WORDS)


def read_text_snippet(path: Path, max_chars: int = 400) -> str:
    if path.suffix.lower() in {".txt", ".md", ".csv", ".html", ".htm", ".json"}:
        try:
            return path.read_text(encoding="utf-8", errors="ignore")[:max_chars]
        except OSError:
            return ""
    return ""


def ollama_classify(path: Path) -> str | None:
    snippet = read_text_snippet(path)
    prompt = (
        "Classify this downloaded file into EXACTLY ONE category from this list:\n"
        f"{', '.join(ALLOWED_AI_CATEGORIES)}\n\n"
        f"Filename: {path.name}\n"
        f"Extension: {path.suffix}\n"
        + (f"Snippet: {snippet[:300]}\n" if snippet else "")
        + "\nReply with ONLY the exact category name, nothing else."
    )
    payload = json.dumps({
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0, "num_predict": 24},
    }).encode("utf-8")
    req = urllib.request.Request(
        OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            answer = data.get("response", "").strip().splitlines()[0].strip("`'\" .")
            for cat in ALLOWED_AI_CATEGORIES:
                if answer.lower() == cat.lower():
                    return cat
    except (urllib.error.URLError, TimeoutError, IndexError, ValueError, KeyError, OSError):
        return None
    return None


def classify(path: Path, use_ai: bool = False) -> tuple[str, str]:
    ext = path.suffix.lower()
    name_l = re.sub(r"[_\-]+", " ", path.name.lower())

    if is_sensitive(path):
        return "Sensitive_Keys", "sensitive-guardrail"

    for category, keywords in KEYWORD_RULES:
        if any(kw in name_l for kw in keywords):
            return category, f"keyword:{category}"

    ext_cat = EXT_MAP.get(ext, "Other")

    # Ask local Ollama only when a document/other file didn't match a keyword rule.
    if use_ai and ext_cat in {"Documents", "Other"}:
        ai_cat = ollama_classify(path)
        if ai_cat:
            return ai_cat, f"ollama:{OLLAMA_MODEL}"

    return ext_cat, f"ext:{ext or 'none'}"


def unique_dest(target_dir: Path, filename: str) -> Path:
    candidate = target_dir / filename
    if not candidate.exists():
        return candidate
    stem = Path(filename).stem
    suffix = Path(filename).suffix
    i = 1
    while True:
        c = target_dir / f"{stem}_{i}{suffix}"
        if not c.exists():
            return c
        i += 1


def find_existing_duplicate(target_dir: Path, file_hash: str, file_size: int) -> Path | None:
    if not target_dir.exists():
        return None
    for entry in target_dir.iterdir():
        if entry.is_file():
            try:
                if entry.stat().st_size == file_size and sha256_file(entry) == file_hash:
                    return entry
            except OSError:
                continue
    return None


def gather_files(root: Path, rescan: bool) -> list[Path]:
    files: list[Path] = []
    if not root.exists():
        return files
    for item in root.iterdir():
        if item.is_file() and item.name.lower() != "desktop.ini":
            if item.suffix.lower() not in IGNORE_EXTS:
                files.append(item)
    if rescan:
        for sub in RESCAN_SUBFOLDERS:
            sp = root / sub
            if sp.is_dir():
                for item in sp.iterdir():
                    if item.is_file() and item.suffix.lower() not in IGNORE_EXTS:
                        files.append(item)
    return sorted(files)


def run_sort(root: Path, apply: bool, rescan: bool, use_ai: bool) -> int:
    files = gather_files(root, rescan=rescan)
    if not files:
        print(f"Nothing to sort in {root}.")
        return 0

    batch_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    planned: list[tuple[Path, Path, str, str]] = []

    for f in files:
        cat, reason = classify(f, use_ai=use_ai)
        target_dir = root / Path(cat)
        # Skip if already sitting in its target folder.
        if f.parent.resolve() == target_dir.resolve():
            continue

        file_size = f.stat().st_size
        fhash = sha256_file(f)
        dup = find_existing_duplicate(target_dir, fhash, file_size)
        if dup is not None:
            target_dir = root / "_Review_Duplicates"
            reason = f"duplicate-of:{dup.name}"

        dest = unique_dest(target_dir, f.name)
        planned.append((f, dest, reason, fhash))

    if not planned:
        print(f"All files in {root} are already neatly sorted.")
        return 0

    mode_label = "APPLY" if apply else "DRY-RUN"
    print(f"=== SmartSorter [{mode_label}] ({len(planned)} file(s)) ===")
    moved = 0
    history_records = []
    for src, dst, reason, fhash in planned:
        rel_src = src.relative_to(root)
        rel_dst = dst.relative_to(root)
        print(f"  {rel_src}  -->  {rel_dst}   [{reason}]")
        if apply:
            try:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src), str(dst))
                moved += 1
                history_records.append({
                    "batch_id": batch_id,
                    "time": datetime.now(timezone.utc).isoformat(),
                    "from": str(src),
                    "to": str(dst),
                    "reason": reason,
                    "sha256": fhash,
                })
            except OSError as e:
                print(f"    [SKIPPED: {e}]")

    if apply and history_records:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        with HISTORY_FILE.open("a", encoding="utf-8") as hf:
            for rec in history_records:
                hf.write(json.dumps(rec) + "\n")
        # Remove empty old flat subfolders after rescan (only if empty).
        if rescan:
            for sub in RESCAN_SUBFOLDERS:
                sp = root / sub
                if sp.is_dir() and not any(sp.iterdir()):
                    sp.rmdir()
                    print(f"  Removed empty folder: {sub}\\")
        print(f"Done: moved {moved} file(s). Undo anytime with: sort-undo")
    elif not apply:
        print("Preview only. Run with --apply (or 'sort-now') to move files.")

    return moved


def undo_last_batch() -> int:
    if not HISTORY_FILE.exists():
        print("No move history found.")
        return 0
    lines = [ln.strip() for ln in HISTORY_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        print("Move history is empty.")
        return 0
    records = [json.loads(ln) for ln in lines]
    last_batch = records[-1]["batch_id"]
    to_undo = [r for r in records if r["batch_id"] == last_batch]
    remaining = [r for r in records if r["batch_id"] != last_batch]

    restored = 0
    for rec in reversed(to_undo):
        cur = Path(rec["to"])
        orig = Path(rec["from"])
        if cur.exists() and not orig.exists():
            orig.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(cur), str(orig))
            print(f"  RESTORED: {cur.name} -> {orig}")
            restored += 1
        else:
            print(f"  SKIPPED (missing or target occupied): {cur}")

    HISTORY_FILE.write_text(
        "\n".join(json.dumps(r) for r in remaining) + ("\n" if remaining else ""),
        encoding="utf-8",
    )
    print(f"Undid batch {last_batch}: restored {restored}/{len(to_undo)} file(s).")
    return restored


def watch_loop(root: Path, use_ai: bool, interval: float = 5.0) -> None:
    print(f"Watching {root} every {interval:.0f}s (AI={'on' if use_ai else 'off'}). Press Ctrl+C to stop.")
    try:
        while True:
            run_sort(root, apply=True, rescan=False, use_ai=use_ai)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped watching.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Local AI-Assisted File Organizer")
    parser.add_argument("--path", default=str(DOWNLOADS), help="Folder to sort (default: Downloads)")
    parser.add_argument("--apply", action="store_true", help="Actually move files (default: dry-run)")
    parser.add_argument("--rescan", action="store_true", help="Also re-classify PDFs, Documents, and Data subfolders")
    parser.add_argument("--ai", action="store_true", help="Use local Ollama (qwen3.5:2b) for ambiguous files")
    parser.add_argument("--watch", action="store_true", help="Continuously watch and auto-sort")
    parser.add_argument("--undo", action="store_true", help="Undo the most recent batch of moves")
    args = parser.parse_args()

    if args.undo:
        undo_last_batch()
        return

    root = Path(args.path)
    if args.watch:
        watch_loop(root, use_ai=args.ai)
        return

    run_sort(root, apply=args.apply, rescan=args.rescan, use_ai=args.ai)


if __name__ == "__main__":
    main()
