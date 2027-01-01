# SmartSorter

Undo-safe, zero-cloud local file organizer for Windows `Downloads/` with optional local Ollama AI classification.

## Overview
Automatically classifies cluttered downloaded files into domain folders (`Hackathons`, `Career`, `Books`, `Study/*`, `Scans`, etc.) without deleting any file.

## Key Features
- **Safety guardrails:** Skips active downloads (`.crdownload`, `.part`, `.tmp`, `.opdownload`).
- **Sensitive-file isolation:** Routes `.pem`, `.key`, `.env`, `.pfx`, `.p12`, `.kdbx`, and credential-named files into `Sensitive_Keys/`.
- **Exact duplicate detection:** SHA-256 comparison moves duplicates to `_Review_Duplicates/` (never deletes).
- **Ordered keyword classifier:** Fast rule-based routing tailored to engineering coursework, hackathons, books, and career documents.
- **Optional local AI fallback (`--ai`):** Uses local Ollama (`http://127.0.0.1:11434`, `qwen3.5:2b`) for ambiguous filenames.
- **Undo support (`--undo`):** Logs every move in `history.jsonl` (gitignored locally) for clean rollback.

## Installation & Usage
Requires Python 3.10+ (standard library only; Ollama optional).

```powershell
python smart_sorter.py                  # Dry-run preview (no moves)
python smart_sorter.py --apply          # Apply moves on Downloads root
python smart_sorter.py --ai --apply     # Use local Ollama for ambiguous files
python smart_sorter.py --watch          # Watch Downloads every 5s
python smart_sorter.py --undo           # Undo most recent batch
```

## Security & Limitations
- Never transmits filenames or file contents to cloud APIs.
- Rule-based classification relies on filenames (does not OCR PDFs).
- `history.jsonl` is excluded from Git to avoid publishing personal download histories.

## License
MIT License — see [LICENSE](./LICENSE).