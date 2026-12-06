// Posts Semgrep findings on a pull request:
//   1. one summary comment (updated in place on every run)
//   2. one review with inline comments on the changed lines that have issues
// Input: ./semgrep.json (semgrep --json output). Called from actions/github-script.

const fs = require("fs");

const SUMMARY_MARK = "<!-- semgrep-pr-summary -->";
const MAX_INLINE = 30;
const ICON = { ERROR: "🔴", WARNING: "🟡", INFO: "🔵" };

const firstSentence = (s) =>
  (String(s).replace(/\s+/g, " ").match(/^.*?[.!?](\s|$)/) || [s])[0].trim().replace(/\|/g, "\\|"); // safe inside a table cell
const rule = (r) => r.check_id.split(".").pop();
const cwe = (r) => [].concat(r.extra?.metadata?.cwe || [])[0] || "";

// Right-side line numbers that appear in the PR diff, per file.
function diffLines(files) {
  const map = new Map();
  for (const f of files) {
    if (!f.patch) continue;
    const lines = new Set();
    let n = 0;
    for (const l of f.patch.split("\n")) {
      const h = l.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
      if (h) { n = Number(h[1]); continue; }
      if (l.startsWith("-") || l.startsWith("\\")) continue;
      lines.add(n++);
    }
    map.set(f.filename, lines);
  }
  return map;
}

module.exports = async ({ github, context, core }) => {
  const { owner, repo } = context.repo;
  const pr = context.payload.pull_request;
  const results = JSON.parse(fs.readFileSync("semgrep.json", "utf8")).results || [];
  core.setOutput("count", String(results.length));

  try {
    const files = await github.paginate(github.rest.pulls.listFiles, { owner, repo, pull_number: pr.number, per_page: 100 });
    const inDiff = diffLines(files);

    // ---- inline review comments (skip ones already posted on a previous run)
    const existing = await github.paginate(github.rest.pulls.listReviewComments, { owner, repo, pull_number: pr.number, per_page: 100 });
    const tag = (r) => `<!-- semgrep:${rule(r)}:${r.path}:${r.start.line} -->`;
    const posted = (r) => existing.some((c) => c.body.includes(tag(r)));

    const inline = [];
    const outside = [];
    for (const r of results) {
      if (inDiff.get(r.path)?.has(r.start.line)) {
        if (!posted(r)) inline.push(r);
      } else {
        outside.push(r);
      }
    }

    const batch = inline.slice(0, MAX_INLINE);
    if (batch.length) {
      await github.rest.pulls.createReview({
        owner, repo, pull_number: pr.number, commit_id: pr.head.sha, event: "COMMENT",
        body: `Semgrep found ${results.length} new issue(s) in this PR. Inline comments are on the affected lines.`,
        comments: batch.map((r) => ({
          path: r.path,
          line: r.start.line,
          side: "RIGHT",
          body:
            `${ICON[r.extra.severity] || "⚠️"} **${rule(r)}** (${r.extra.severity.toLowerCase()})\n\n` +
            `${String(r.extra.message).replace(/\s+/g, " ").trim()}\n\n` +
            (cwe(r) ? `_${cwe(r)}_\n` : "") +
            tag(r),
        })),
      });
    }

    // ---- summary comment (create or update)
    const link = (r) =>
      `[\`${r.path}:${r.start.line}\`](https://github.com/${owner}/${repo}/blob/${pr.head.sha}/${r.path}#L${r.start.line})`;
    const rows = results
      .map((r) => `| ${ICON[r.extra.severity] || "⚠️"} | \`${rule(r)}\` | ${link(r)} | ${firstSentence(r.extra.message)} |`)
      .join("\n");
    const body =
      `${SUMMARY_MARK}\n## Semgrep results\n\n` +
      (results.length
        ? `Found **${results.length}** issue(s) introduced by this PR.\n\n| | Rule | Location | Why |\n|---|---|---|---|\n${rows}\n` +
          (outside.length ? `\n_${outside.length} finding(s) are on lines outside the diff, so they have no inline comment._\n` : "") +
          (inline.length > MAX_INLINE ? `\n_Inline comments capped at ${MAX_INLINE}._\n` : "")
        : `✅ No new issues introduced by this PR (as of \`${pr.head.sha.slice(0, 7)}\`).\n`);

    const comments = await github.paginate(github.rest.issues.listComments, { owner, repo, issue_number: pr.number, per_page: 100 });
    const prev = comments.find((c) => c.body.startsWith(SUMMARY_MARK));
    if (prev) {
      await github.rest.issues.updateComment({ owner, repo, comment_id: prev.id, body });
    } else if (results.length) {
      await github.rest.issues.createComment({ owner, repo, issue_number: pr.number, body });
    }
  } catch (e) {
    // e.g. PRs from forks get a read-only token. Still fail the check on findings.
    core.warning(`Could not post PR comments: ${e.message}`);
  }
};
