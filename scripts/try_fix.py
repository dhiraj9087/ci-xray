"""Ask the local model to fix one workflow file, verify the fix, and print the result.

Usage: uv run python scripts/try_fix.py <workflow file> <category> [line]
e.g.   uv run python scripts/try_fix.py \
           tests/fixtures/repo/.github/workflows/title-injection.yml template-injection 11

Nothing is stored. For a finding from a real scan, use `xray fix <finding id>`.
"""
import sys
import time
from pathlib import Path

from ci_xray.config import settings
from ci_xray.fixes import OllamaModel
from ci_xray.verify import suggest

path, category = Path(sys.argv[1]), sys.argv[2]
line = int(sys.argv[3]) if len(sys.argv) > 3 else None

model = OllamaModel(settings.ollama_url, settings.fix_model)
start = time.monotonic()
outcome = suggest(model, category=category, file_path=f".github/workflows/{path.name}",
                  line=line, content=path.read_text())
print(f"{'VERIFIED' if outcome.verified else 'REJECTED'}  "
      f"({model.name}, {time.monotonic() - start:.1f} s incl. two scans)")
print("\n".join(outcome.log))
if outcome.explanation:
    print(f"\nmodel says: {outcome.explanation}")
print(f"\n{outcome.diff or '(no diff)'}")
