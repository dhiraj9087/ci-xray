import json

import httpx
import pytest

from ci_xray.fixes import (
    FIXABLE,
    MODEL_HINTS,
    OllamaModel,
    build_prompt,
    changed_lines,
    context_size,
    keep_local,
    make_diff,
    parse_reply,
    retry_note,
)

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
    assert seen["options"] == {"temperature": 0, "num_ctx": 4096}
    assert model.name == "ollama/qwen2.5-coder:7b"


def test_ollama_missing_model_says_how_to_fix_it() -> None:
    fake = httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(404, json={"error": "model not found"})))
    model = OllamaModel("http://ollama", "tiny:1b", client=fake)
    with pytest.raises(RuntimeError, match="ollama pull tiny:1b"):
        model.complete("s", "p")


LONG = "".join(f"# line {n}\n" for n in range(1, 31))  # lines 1-30


def test_keep_local_undoes_changes_far_from_the_problem() -> None:
    new = LONG.replace("# line 2\n", "").replace("# line 25\n", "# FIXED 25\n")
    kept, dropped = keep_local(LONG, new, 25, "template-injection")
    assert (kept, dropped) == (LONG.replace("# line 25\n", "# FIXED 25\n"), 1)


def test_keep_local_lets_permissions_move_to_a_job_far_away() -> None:
    old = "permissions:\n  issues: write\n" + LONG
    new = "permissions:\n  contents: read\n" + LONG.replace(
        "# line 28\n", "# line 28\n    permissions:\n      issues: write\n")
    assert keep_local(old, new, 2, "excessive-permissions") == (new, 0)
    assert keep_local(old, new, 2, "template-injection")[1] == 1  # only for permissions


def test_keep_local_without_a_line_keeps_everything() -> None:
    assert keep_local(LONG, "x\n", None, "template-injection") == ("x\n", 0)


def test_prompt_includes_scanner_messages_and_the_recipe() -> None:
    p = build_prompt(problem="p", why="w", how=MODEL_HINTS["credential-persistence"],
                     file_path=".github/workflows/x.yml", line=3, content="a: 1\n",
                     messages=["does not set\n   persist-credentials: false"])
    assert "- does not set persist-credentials: false\n" in p
    assert "persist-credentials: false under" in p


def test_only_clear_local_problems_are_offered() -> None:
    assert set(MODEL_HINTS) == FIXABLE
    assert "unpinned-action" not in FIXABLE  # a model would invent the commit SHA


def test_context_grows_with_the_file_but_is_capped() -> None:
    assert context_size("x" * 300) == 4096
    assert context_size("x" * 12_000) == 10240   # 8000 + 1024, rounded up to 2048s
    assert context_size("x" * 90_000) == 16384


def test_retry_note_explains_the_rejection() -> None:
    note = retry_note(["The problem is still there."], "-old\n+new\n")
    assert "- The problem is still there.\n" in note
    assert "-old\n+new" in note
    assert "Start from the original file" in note
