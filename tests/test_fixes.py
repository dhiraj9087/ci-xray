import json

import httpx
import pytest

from ci_xray.fixes import OllamaModel, build_prompt, changed_lines, make_diff, parse_reply

ORIGINAL = """name: greet
on: pull_request
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Thanks for ${{ github.event.pull_request.title }}"
"""

FIXED = """name: greet
on: pull_request
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Thanks for $TITLE"
        env:
          TITLE: ${{ github.event.pull_request.title }}
"""


def test_prompt_numbers_lines_and_names_the_problem() -> None:
    p = build_prompt(problem="Untrusted input runs as code", why="w", how="h",
                     file_path=".github/workflows/greet.yml", line=7, content=ORIGINAL)
    assert "line 7 of .github/workflows/greet.yml" in p
    assert '   7 |       - run: echo "Thanks for' in p


def test_parse_reply_extracts_the_yaml_and_explanation() -> None:
    reply = f"Here is the fix:\n```yaml\n{FIXED}```\nI moved the title into an env var."
    content, why = parse_reply(reply)
    assert content == FIXED
    assert why == "Here is the fix: I moved the title into an env var."


def test_parse_reply_without_a_code_block_gives_no_fix() -> None:
    assert parse_reply("Sorry, I can't help with that.")[0] is None


def test_diff_counts_only_real_changes() -> None:
    diff = make_diff(".github/workflows/greet.yml", ORIGINAL, FIXED.rstrip("\n"))
    assert diff.startswith("--- a/.github/workflows/greet.yml")
    assert changed_lines(diff) == 4  # 1 line removed, 3 added; dropped final newline ignored


def test_ollama_client_sends_a_deterministic_chat_request() -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"message": {"content": "ok"}})

    fake = httpx.Client(transport=httpx.MockTransport(handler))
    model = OllamaModel("http://127.0.0.1:11434/", "qwen2.5-coder:7b", client=fake)
    assert model.complete("sys", "prompt") == "ok"
    assert seen["url"] == "http://127.0.0.1:11434/api/chat"
    assert seen["stream"] is False
    assert seen["options"] == {"temperature": 0}
    assert model.name == "ollama/qwen2.5-coder:7b"


def test_ollama_missing_model_says_how_to_fix_it() -> None:
    fake = httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(404, json={"error": "model not found"})))
    model = OllamaModel("http://ollama", "tiny:1b", client=fake)
    with pytest.raises(RuntimeError, match="ollama pull tiny:1b"):
        model.complete("s", "p")
