"""Ask the local model to fix one workflow file and print the result.

Usage: uv run python scripts/try_fix.py <workflow file> <category> [line]
e.g.   uv run python scripts/try_fix.py \
           tests/fixtures/repo/.github/workflows/title-injection.yml template-injection 11

No verification yet: Step 2 adds the re-scan that decides whether a fix is shown.
"""
import sys
import time
from pathlib import Path

from ci_xray.config import settings
from ci_xray.explain import explain
from ci_xray.fixes import (
    SYSTEM_PROMPT,
    OllamaModel,
    build_prompt,
    changed_lines,
    make_diff,
    parse_reply,
)

path, category = Path(sys.argv[1]), sys.argv[2]
line = int(sys.argv[3]) if len(sys.argv) > 3 else None
original = path.read_text()
text = explain(category)
rel = f".github/workflows/{path.name}"

model = OllamaModel(settings.ollama_url, settings.fix_model)
start = time.monotonic()
reply = model.complete(SYSTEM_PROMPT, build_prompt(problem=text.name, why=text.why,
                                                   how=text.fix, file_path=rel, line=line,
                                                   content=original))
fixed, why = parse_reply(reply)
print(f"model: {model.name}, {time.monotonic() - start:.1f} s")
if fixed is None:
    print("no yaml block in the reply:\n" + reply)
    sys.exit(1)
diff = make_diff(rel, original, fixed)
print(f"explanation: {why}\nchanged lines: {changed_lines(diff)}\n\n{diff or '(no change)'}")
