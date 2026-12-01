#!/usr/bin/env bash
# Publish docs/ to the repository's configured GitHub Pages source branch.
# The repository currently uses the legacy gh-pages branch as its Pages source,
# so this intentionally uses a normal Git push instead of actions/deploy-pages.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DIR="${ROOT}/docs"
PUBLISH_BRANCH="${STREAMCRACK_PAGES_BRANCH:-gh-pages}"
WORKTREE_BASE="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
WORKTREE="${WORKTREE_BASE}/streamcrack-pages-${GITHUB_RUN_ID:-$$}"

if [[ ! -d "${SOURCE_DIR}" ]]; then
  echo "Pages source directory not found: ${SOURCE_DIR}" >&2
  exit 1
fi
if [[ ! -d "${ROOT}/.git" ]]; then
  echo "Repository checkout not found: ${ROOT}" >&2
  exit 1
fi
if ! git -C "${ROOT}" remote get-url origin >/dev/null 2>&1; then
  echo "Git remote 'origin' is not configured." >&2
  exit 1
fi

git -C "${ROOT}" fetch --no-tags origin "+refs/heads/${PUBLISH_BRANCH}:refs/remotes/origin/${PUBLISH_BRANCH}"
if ! git -C "${ROOT}" show-ref --verify --quiet "refs/remotes/origin/${PUBLISH_BRANCH}"; then
  echo "Pages source branch does not exist: ${PUBLISH_BRANCH}" >&2
  exit 1
fi
if [[ -e "${WORKTREE}" ]]; then
  echo "Temporary Pages worktree already exists: ${WORKTREE}" >&2
  exit 1
fi

cleanup() {
  git -C "${ROOT}" worktree remove --force "${WORKTREE}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

git -C "${ROOT}" worktree add --detach "${WORKTREE}" "refs/remotes/origin/${PUBLISH_BRANCH}"

# Keep the branch's own .git worktree metadata and replace only published files.
find "${WORKTREE}" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf -- {} +
cp -a "${SOURCE_DIR}/." "${WORKTREE}/"

# Resolve the site version from the package manifest before publishing.
bash "${ROOT}/scripts/render-pages-version.sh" "${ROOT}/Cargo.toml" "${WORKTREE}/index.html"

git -C "${WORKTREE}" add --all
if git -C "${WORKTREE}" diff --cached --quiet; then
  echo "GitHub Pages content is already up to date on ${PUBLISH_BRANCH}."
  exit 0
fi

git -C "${WORKTREE}" config user.name "github-actions[bot]"
git -C "${WORKTREE}" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git -C "${WORKTREE}" commit -m "chore(pages): publish ${GITHUB_SHA:-main}"
git -C "${WORKTREE}" push origin "HEAD:refs/heads/${PUBLISH_BRANCH}"

echo "Published ${SOURCE_DIR} to ${PUBLISH_BRANCH}."
