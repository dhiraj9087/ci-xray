"""Plain-English text for each category: what it means, why it matters, how to fix it."""
from dataclasses import dataclass

ZIZMOR = "https://docs.zizmor.sh/audits/"


@dataclass(frozen=True)
class Explanation:
    name: str
    why: str
    fix: str
    docs: str


EXPLANATIONS: dict[str, Explanation] = {
    "template-injection": Explanation(
        "Untrusted input runs as code",
        "Text an outsider controls, like a pull request title, an issue body or a branch "
        "name, is pasted straight into a shell script. A crafted title can run commands "
        "with your workflow's token.",
        "Pass the value through an environment variable (env: TITLE: ${{ ... }}) and use "
        '"$TITLE" in the script instead of ${{ ... }}.',
        ZIZMOR + "#template-injection"),
    "dangerous-trigger": Explanation(
        "Risky workflow trigger",
        "Triggers like pull_request_target and workflow_run run with your secrets and a "
        "write token, even when the change comes from a stranger's fork.",
        "Use pull_request where you can. If you need pull_request_target, never check out "
        "or run the pull request's code in it.",
        ZIZMOR + "#dangerous-triggers"),
    "untrusted-checkout": Explanation(
        "Runs code from an untrusted pull request",
        "A privileged workflow checks out a fork's code and then builds, tests or runs it, "
        "so the fork's code runs with your secrets.",
        "Run untrusted code in an unprivileged pull_request workflow. Do privileged work "
        "in a separate workflow that only reads its results.",
        ZIZMOR + "#dangerous-checkout"),
    "excessive-permissions": Explanation(
        "Token has more permissions than it needs",
        "The workflow's GITHUB_TOKEN can push code, create releases or change settings. "
        "If any step is compromised, so is everything the token can touch.",
        "Add permissions: contents: read at the top of the workflow and grant more only "
        "to the job that needs it.",
        ZIZMOR + "#excessive-permissions"),
    "unpinned-action": Explanation(
        "Action not pinned to a fixed version",
        "Tags like @v4 and branches like @main can be moved to new code at any time. That "
        "is how the tj-actions/changed-files compromise reached thousands of repos in 2025.",
        "Pin the full commit SHA and keep the version as a comment "
        "(uses: actions/checkout@<sha> # v4.2.2). Let Dependabot update it.",
        ZIZMOR + "#unpinned-uses"),
    "credential-persistence": Explanation(
        "Credentials left where they can leak",
        "actions/checkout saves the token in .git/config by default. Uploading the "
        "workspace as an artifact, or a later step, can then expose it.",
        "Set persist-credentials: false on actions/checkout unless a later step really "
        "needs to push.",
        ZIZMOR + "#artipacked"),
    "hardcoded-secret": Explanation(
        "Secret written into a workflow file",
        "Anyone who can read the repository can read the secret, and it stays in git "
        "history even after you delete the line.",
        "Rotate the secret now and treat it as leaked. Then store it in GitHub secrets, "
        "or use OIDC so there is no long-lived secret at all.",
        "https://github.com/gitleaks/gitleaks"),
    "cache-poisoning": Explanation(
        "Release build uses a cache an attacker could poison",
        "Caches written by less trusted workflows can be restored into a release build, "
        "so tampered dependencies end up in what you ship.",
        "Turn caching off in workflows that build or publish releases.",
        ZIZMOR + "#cache-poisoning"),
    "self-hosted-runner": Explanation(
        "Untrusted code can run on your own machine",
        "Pull requests from forks can run on a self-hosted runner, and whatever they leave "
        "behind persists for the next job.",
        "Use GitHub-hosted runners for public pull requests, or ephemeral, isolated "
        "self-hosted runners.",
        ZIZMOR + "#self-hosted-runner"),
    "untrusted-source": Explanation(
        "Code from a source you can't vouch for",
        "Actions from unverified or archived repositories, and scripts downloaded and run "
        "without checks, are an easy way into your build.",
        "Prefer well-maintained actions from verified creators, pin and review them, and "
        "verify checksums of anything you download.",
        ZIZMOR),
    "vulnerable-dependency": Explanation(
        "Build component with a known vulnerability",
        "An action or tool in the pipeline has a published security advisory.",
        "Update it to a fixed version.",
        ZIZMOR + "#known-vulnerable-actions"),
    "lint": Explanation(
        "Workflow quality issues",
        "Not security problems on their own, but they make workflows harder to review and "
        "sometimes hide real bugs.",
        "Fix them as the message suggests.",
        "https://github.com/rhysd/actionlint"),
}

FALLBACK = Explanation("Other findings", "Findings this version can't classify yet.",
                       "See the message for details.", ZIZMOR)


def explain(category: str) -> Explanation:
    return EXPLANATIONS.get(category, FALLBACK)
