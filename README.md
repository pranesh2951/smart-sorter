# SmartSorter

Undo-safe local AI file organizer for Windows `Downloads/` — zero cloud uploads.

- Sensitive-file isolation (`Sensitive_Keys/`)
- Exact SHA-256 duplicate isolation (`_Review_Duplicates/`)
- Domain keyword rules + optional local Ollama (`qwen3.5:2b`) fallback
- JSONL undo history (`--undo`)

## Usage
```powershell
python smart_sorter.py          # Dry-run preview
python smart_sorter.py --apply  # Apply moves
python smart_sorter.py --undo   # Undo last batch
```