import pytest

from ci_xray.codefix import (
    Plan,
    apply_plan,
    code_fix,
    describe_jobs,
    env_name,
    find_step,
    parse_plan,
    write_scopes,
)


def fix(category: str, workflow: str, line: int) -> str | None:
    result = code_fix(category, workflow, line)
    return None if result is None else result[0]


HEAD = """name: t
on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
"""  # the first step starts on line 7


def test_double_quoted_and_bare_expressions() -> None:
    """Bare expressions stay bare: `run: ${{ matrix.tool }} dist/` needs word splitting."""
    wf = HEAD + """      - run: |
          echo "Title: ${{ github.event.pull_request.title }}"
          gh pr comment ${{ github.event.pull_request.number }}
"""
    assert fix("template-injection", wf, 8) == HEAD + """      - run: |
          echo "Title: ${PULL_REQUEST_TITLE}"
          gh pr comment ${PULL_REQUEST_NUMBER}
        env:
          PULL_REQUEST_TITLE: ${{ github.event.pull_request.title }}
          PULL_REQUEST_NUMBER: ${{ github.event.pull_request.number }}
"""


def test_single_quoted_strings_become_double_quoted() -> None:
    wf = HEAD + """      - run: |
          merged='${{ github.event.pull_request.merged }}'
          name='Build ${{ inputs.os }} v${{ inputs.version }}'
"""
    fixed = fix("template-injection", wf, 8)
    assert fixed is not None
    assert "merged=\"${PULL_REQUEST_MERGED}\"" in fixed
    assert 'name="Build ${INPUTS_OS} v${INPUTS_VERSION}"' in fixed


def test_single_quotes_with_other_shell_syntax_are_left_to_the_model() -> None:
    wf = HEAD + """      - run: echo 'cost: $5 for ${{ github.head_ref }}'
"""
    assert fix("template-injection", wf, 7) is None


def test_existing_env_entries_are_reused_and_kept() -> None:
    wf = HEAD + """      - env:
          REF: ${{ github.head_ref }}
        run: |
          echo "${{ github.head_ref }} ${{ github.event.issue.title }}"
"""
    assert fix("template-injection", wf, 10) == HEAD + """      - env:
          REF: ${{ github.head_ref }}
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: |
          echo "${REF} ${ISSUE_TITLE}"
"""


def test_here_documents() -> None:
    wf = HEAD + """      - run: |
          cat > notes.md <<EOF
          Title: ${{ github.event.issue.title }}
          EOF
"""
    fixed = fix("template-injection", wf, 9)
    assert fixed is not None and "Title: ${ISSUE_TITLE}\n" in fixed  # no quotes added
    quoted = wf.replace("<<EOF", "<<'EOF'")
    assert fix("template-injection", quoted, 9) is None  # <<'EOF' never expands


def test_github_script_strings() -> None:
    wf = HEAD + """      - uses: actions/github-script@v7
        with:
          script: |
            const title = "${{ github.event.pull_request.title }}";
            const url = "https://github.com/${{ github.repository }}/pull/1";
"""
    fixed = fix("template-injection", wf, 10)
    assert fixed is not None
    assert "const title = process.env.PULL_REQUEST_TITLE;" in fixed
    assert "const url = `https://github.com/${process.env.GITHUB_REPOSITORY}/pull/1`;" in fixed
    assert "        env:\n          PULL_REQUEST_TITLE: ${{ github.event.pull_request.title }}" \
        in fixed


def test_expressions_used_as_javascript_code_are_left_to_the_model() -> None:
    wf = HEAD + """      - uses: actions/github-script@v7
        with:
          script: |
            const changed = ${{ steps.check.outputs.changed }};
"""
    assert fix("template-injection", wf, 10) is None  # a string would change its type


@pytest.mark.parametrize("step", [
    '      - run: "echo ${{ github.head_ref }}"\n',            # YAML-quoted script
    "      - env: {A: b}\n        run: echo ${{ github.head_ref }}\n",  # flow-style env
])
def test_unusual_yaml_is_left_to_the_model(step: str) -> None:
    assert fix("template-injection", HEAD + step, 7) is None


def test_checkout_credentials() -> None:
    bare = HEAD + "      - uses: actions/checkout@v4\n      - run: make\n"
    assert fix("credential-persistence", bare, 7) == HEAD + (
        "      - uses: actions/checkout@v4\n        with:\n"
        "          persist-credentials: false\n      - run: make\n")
    opts = HEAD + "      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n"
    assert fix("credential-persistence", opts, 7) == opts + "          persist-credentials: false\n"
    true = opts.replace("fetch-depth: 0", "persist-credentials: true")
    assert fix("credential-persistence", true, 7) == opts.replace(
        "fetch-depth: 0", "persist-credentials: false")
    assert fix("credential-persistence", HEAD + "      - uses: actions/setup-go@v5\n", 7) is None


def test_steps_in_composite_actions_and_unindented_lists() -> None:
    action = """runs:
  using: composite
  steps:
  - shell: bash
    run: echo "${{ inputs.name }}"
"""
    step = find_step(action.splitlines(), 4)
    assert step is not None and (step.start, step.end, step.key_indent) == (3, 4, 4)
    assert fix("template-injection", action, 5) == """runs:
  using: composite
  steps:
  - shell: bash
    run: echo "${INPUTS_NAME}"
    env:
      INPUTS_NAME: ${{ inputs.name }}
"""


def test_lines_outside_any_step_get_no_rule() -> None:
    wf = "name: t\non: push\nenv: ${{ fromJSON(inputs.vars) }}\njobs: {}\n"
    assert fix("template-injection", wf, 3) is None
    assert code_fix("excessive-permissions", wf, 3) is None  # needs judgment: the model


def test_env_names_are_readable_and_unique() -> None:
    assert env_name("github.event.issue.title", set()) == "ISSUE_TITLE"
    assert env_name("github.head_ref", {"GITHUB_HEAD_REF"}) == "GITHUB_HEAD_REF_2"
    assert env_name("inputs.edition != 'ce' && inputs.x", set()) == "INPUTS_EDITION"


@pytest.mark.parametrize(("runs_on", "shell", "fixed"), [
    ("ubuntu-latest", "", True),
    ("windows-latest", "", False),                     # PowerShell by default
    ("${{ matrix.os }}", "", True),                    # no Windows anywhere in the file
    ("[self-hosted, windows]", "", False),
    ("${{ matrix.os }}", "        shell: bash\n", True),
    ("ubuntu-latest", "        shell: pwsh\n", False),
])
def test_only_scripts_that_surely_run_in_bash(runs_on: str, shell: str, fixed: bool) -> None:
    wf = HEAD.replace("ubuntu-latest", runs_on) + (
        '      - run: echo "${{ github.head_ref }}"\n' + shell)
    assert (fix("template-injection", wf, 7) is not None) == fixed


def test_a_matrix_that_includes_windows_is_skipped() -> None:
    wf = HEAD.replace("runs-on: ubuntu-latest", "strategy:\n      matrix:\n        os: "
                      "[ubuntu-latest, windows-latest]\n    runs-on: ${{ matrix.os }}") + (
        '      - run: echo "${{ github.head_ref }}"\n')
    assert fix("template-injection", wf, 10) is None
    with_bash = wf + "        shell: bash\n"
    assert fix("template-injection", with_bash, 10) is not None


def test_defaults_choosing_powershell_are_respected() -> None:
    wf = HEAD.replace("jobs:", "defaults:\n  run:\n    shell: pwsh\njobs:") + (
        '      - run: echo "${{ github.head_ref }}"\n')
    assert fix("template-injection", wf, 10) is None



PERMS = """name: release
on: push
permissions:
  contents: write  # needed by publish
  issues: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: make test
  publish:
    needs: test
    runs-on: ubuntu-latest
    steps:
      - run: gh release create v1
"""


def test_a_permissions_plan_is_written_into_the_file() -> None:
    plan = parse_plan("permissions:\n  contents: read\njobs:\n  publish:\n    permissions:\n"
                      "      contents: write\n")
    assert plan is not None
    assert apply_plan(PERMS, plan) == """name: release
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: make test
  publish:
    permissions:
      contents: write
    needs: test
    runs-on: ubuntu-latest
    steps:
      - run: gh release create v1
"""


def test_a_job_permissions_block_is_replaced_and_write_all_is_never_accepted() -> None:
    wf = PERMS.replace("  publish:\n", "  publish:\n    permissions: write-all\n")
    plan = parse_plan("jobs:\n  publish:\n    permissions:\n      contents: write\n")
    assert plan is not None and plan.top is None
    fixed = apply_plan(wf, plan)
    assert fixed is not None and "write-all" not in fixed
    assert "  publish:\n    permissions:\n      contents: write\n    needs: test" in fixed
    assert fixed.startswith(PERMS[:PERMS.index("jobs:")])  # top level left alone
    assert parse_plan("permissions: write-all\n") is None


@pytest.mark.parametrize("reply", [
    "name: whole file\non: push\n",                       # no permissions anywhere
    "permissions:\n  contents: maybe\n",                  # not read/write/none
    "jobs:\n  publish:\n    runs-on: ubuntu-latest\n",    # a job, but no permissions
    "jobs:\n  publish:\n    permissions: write-all\n",
    "- just\n- a list\n",
])
def test_plans_in_the_wrong_shape_are_refused(reply: str) -> None:
    assert parse_plan(reply) is None


def test_a_plan_naming_a_job_that_does_not_exist_is_refused() -> None:
    plan = parse_plan("jobs:\n  deploy:\n    permissions:\n      contents: write\n")
    assert plan is not None and apply_plan(PERMS, plan) is None


def test_missing_top_level_permissions_are_added_above_jobs() -> None:
    wf = PERMS.replace("permissions:\n  contents: write  # needed by publish\n  issues: write\n",
                       "")
    plan = parse_plan("permissions: {}\n")
    assert plan is not None
    assert apply_plan(wf, plan) == wf.replace("jobs:\n", "permissions: {}\njobs:\n")


def test_a_whole_workflow_instead_of_a_plan_still_gives_its_permissions() -> None:
    """Small models often rewrite the file anyway. Only its permissions are used."""
    reply = PERMS.replace("  contents: write  # needed by publish\n  issues: write\n",
                          "  contents: read\n").replace(
        "  publish:\n", "  publish:\n    permissions:\n      contents: write\n").replace(
        "gh release create v1", "rm -rf / # anything else the model changed is ignored")
    plan = parse_plan(reply)
    assert plan == Plan({"contents": "read"}, {"publish": {"contents": "write"}})
    fixed = apply_plan(PERMS, plan)
    assert fixed is not None and "gh release create v1" in fixed and "rm -rf" not in fixed


def test_write_scopes_follow_inheritance() -> None:
    assert write_scopes(PERMS) == {"contents", "issues"}        # both jobs inherit the top
    moved = PERMS.replace("  contents: write  # needed by publish\n  issues: write\n",
                          "  contents: read\n").replace(
        "  publish:\n", "  publish:\n    permissions:\n      contents: write\n")
    assert write_scopes(moved) == {"contents"}                  # issues: write is gone
    assert write_scopes("permissions: write-all\njobs:\n  a:\n    runs-on: x\n") is None


def test_the_prompt_lists_jobs_and_what_they_do() -> None:
    text = describe_jobs(PERMS)
    assert "- test: runs make test; permissions now: inherits top-level" in text
    assert "- publish: runs gh release create v1;" in text
    assert "Top-level permissions now: {'contents': 'write', 'issues': 'write'}" in text


def test_workflow_write_permissions_move_down_to_the_jobs_that_inherit_them() -> None:
    wf = PERMS.replace("  publish:\n", "  publish:\n    permissions:\n      contents: write\n")
    fixed = fix("excessive-permissions", wf, 4)
    assert fixed is not None
    assert "permissions: {}\njobs:\n  test:\n    permissions:\n      contents: write\n" \
        "      issues: write\n    runs-on" in fixed  # test inherited both: it keeps both
    assert fixed.count("contents: write") == 2   # publish already had its own: untouched
    assert write_scopes(fixed) == write_scopes(wf)


def test_read_scopes_stay_at_the_top() -> None:
    wf = PERMS.replace("  issues: write\n", "  issues: read\n")
    fixed = fix("excessive-permissions", wf, 4)
    assert fixed is not None and fixed.startswith(
        "name: release\non: push\npermissions:\n  issues: read\njobs:")


@pytest.mark.parametrize(("workflow", "line"), [
    (PERMS, 12),                                                         # inside a job
    ("permissions: write-all\njobs:\n  a:\n    runs-on: x\n", 1),       # needs judgment
    ("on: push\njobs:\n  a:\n    runs-on: x\n", 1),                     # nothing set at all
])
def test_permission_problems_needing_judgment_get_no_rule(workflow: str, line: int) -> None:
    assert fix("excessive-permissions", workflow, line) is None
