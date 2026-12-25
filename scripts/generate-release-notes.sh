#!/usr/bin/env bash
# Generate deterministic release notes from git history for a release version.
# The release notes include the normalized version (vX.Y.Z), target commit,
# previous version, commit range, per-revision changes, and the supplied
# verification summary. Git tags may use the release-vX.Y.Z naming convention;
# the "release-" prefix is stripped for display and SemVer validation.
# No wall-clock timestamp or remote API output is embedded, so repeated runs
# with the same tag, history, and verification summary produce identical bytes.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TAG=""
OUTPUT=""
PREVIOUS_TAG=""
PREVIOUS_VERSION=""
VERIFICATION_SUMMARY="No verification summary supplied."

normalize_release_version() {
  local value="$1"
  if [[ "$value" == release-* ]]; then
    printf '%s\n' "${value#release-}"
  else
    printf '%s\n' "$value"
  fi
}

usage() {
  cat <<'EOF'
Usage: scripts/generate-release-notes.sh --tag TAG --output FILE [options]

Required:
  --tag TAG                 Release version or tag: vMAJOR.MINOR.PATCH[-PRE][+BUILD]
                            or release-vMAJOR.MINOR.PATCH[-PRE][+BUILD]
  --output FILE             Write Markdown release notes to FILE

Optional:
  --previous-tag TAG        Explicit previous release tag (v* or release-v*; must be an ancestor of HEAD)
  --verification-summary S  Verification summary text included verbatim
  --root DIR                Git repository root (default: this repository)
  -h, --help                Show this help

Version display is normalized to vMAJOR.MINOR.PATCH[-PRE][+BUILD]. If
--previous-tag is omitted, the nearest reachable valid SemVer tag matching
release-v* or v* is used (excluding the target tag itself). With no previous
tag, the notes cover all commits reachable from HEAD as the initial release.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      [[ $# -ge 2 ]] || { echo "error: --tag requires a value" >&2; exit 2; }
      TAG="$2"; shift 2 ;;
    --output)
      [[ $# -ge 2 ]] || { echo "error: --output requires a value" >&2; exit 2; }
      OUTPUT="$2"; shift 2 ;;
    --previous-tag)
      [[ $# -ge 2 ]] || { echo "error: --previous-tag requires a value" >&2; exit 2; }
      PREVIOUS_TAG="$2"; shift 2 ;;
    --verification-summary)
      [[ $# -ge 2 ]] || { echo "error: --verification-summary requires a value" >&2; exit 2; }
      VERIFICATION_SUMMARY="$2"; shift 2 ;;
    --root)
      [[ $# -ge 2 ]] || { echo "error: --root requires a value" >&2; exit 2; }
      ROOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$TAG" ]] || { echo "error: --tag is required" >&2; exit 2; }
[[ -n "$OUTPUT" ]] || { echo "error: --output is required" >&2; exit 2; }

RAW_TAG="$TAG"
TAG="$(normalize_release_version "$RAW_TAG")"
if ! "$SCRIPT_DIR/validate-semver.sh" "$TAG" >/dev/null; then
  echo "error: release tag is not valid semver: $RAW_TAG" >&2
  exit 1
fi

if [[ ! -d "$ROOT" ]]; then
  echo "error: repository root not found: $ROOT" >&2
  exit 1
fi
ROOT="$(cd "$ROOT" && pwd)"
if ! git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "error: not a git repository: $ROOT" >&2
  exit 1
fi

HEAD_SHA="$(git -C "$ROOT" rev-parse --verify 'HEAD^{commit}')"
HEAD_SHORT="$(git -C "$ROOT" rev-parse --short 'HEAD^{commit}')"

if [[ -n "$PREVIOUS_TAG" ]]; then
  RAW_PREVIOUS_TAG="$PREVIOUS_TAG"
  PREVIOUS_VERSION="$(normalize_release_version "$RAW_PREVIOUS_TAG")"
  if ! "$SCRIPT_DIR/validate-semver.sh" "$PREVIOUS_VERSION" >/dev/null; then
    echo "error: previous tag is not valid semver: $RAW_PREVIOUS_TAG" >&2
    exit 1
  fi
  if [[ "$PREVIOUS_VERSION" == "$TAG" ]]; then
    echo "error: previous tag must differ from release tag: $TAG" >&2
    exit 1
  fi
  if ! git -C "$ROOT" rev-parse -q --verify "refs/tags/${PREVIOUS_TAG}^{commit}" >/dev/null; then
    if [[ "$RAW_PREVIOUS_TAG" != release-* ]] && git -C "$ROOT" rev-parse -q --verify "refs/tags/release-${RAW_PREVIOUS_TAG}^{commit}" >/dev/null; then
      PREVIOUS_TAG="release-${RAW_PREVIOUS_TAG}"
    else
      echo "error: previous tag does not exist: $RAW_PREVIOUS_TAG" >&2
      exit 1
    fi
  fi
  if ! git -C "$ROOT" merge-base --is-ancestor "${PREVIOUS_TAG}^{commit}" "$HEAD_SHA"; then
    echo "error: previous tag is not an ancestor of HEAD: $PREVIOUS_TAG" >&2
    exit 1
  fi
else
  # Prefer the nearest reachable release tag; skip tags that do not match strict SemVer.
  CANDIDATE="$(git -C "$ROOT" describe --tags --abbrev=0 --match 'release-v[0-9]*' --match 'v[0-9]*' --exclude "$TAG" --exclude "release-$TAG" HEAD 2>/dev/null || true)"
  if [[ -n "$CANDIDATE" ]]; then
    CANDIDATE_VERSION="$(normalize_release_version "$CANDIDATE")"
    if "$SCRIPT_DIR/validate-semver.sh" "$CANDIDATE_VERSION" >/dev/null 2>&1; then
      PREVIOUS_TAG="$CANDIDATE"
      PREVIOUS_VERSION="$CANDIDATE_VERSION"
    fi
  fi
fi

if [[ -n "$PREVIOUS_TAG" ]]; then
  RANGE="${PREVIOUS_TAG}..HEAD"
  PREVIOUS_DISPLAY="$PREVIOUS_VERSION"
else
  RANGE="HEAD"
  PREVIOUS_DISPLAY="none (initial tagged release; all commits reachable from HEAD)"
fi

COMMIT_COUNT="$(git -C "$ROOT" rev-list --count "$RANGE")"
CHANGES="$(git -C "$ROOT" log --reverse --format='- %h %s (%an)' "$RANGE")"
if [[ -z "$CHANGES" ]]; then
  CHANGES="- No commits in range."
fi

OUT_DIR="$(dirname "$OUTPUT")"
mkdir -p "$OUT_DIR"
TMP_OUT="$(mktemp "${OUT_DIR}/.release-notes.XXXXXX")"
trap 'rm -f "$TMP_OUT"' EXIT

{
  printf '# familyvault %s release notes\n\n' "$TAG"
  printf -- '- Version: `%s`\n' "$TAG"
  printf -- '- Target commit: `%s` (`%s`)\n' "$HEAD_SHA" "$HEAD_SHORT"
  printf -- '- Previous version: %s\n' "$PREVIOUS_DISPLAY"
  printf -- '- Commit range: `%s` (%s commits)\n' "$RANGE" "$COMMIT_COUNT"
  printf -- '- Supported targets: linux/amd64, darwin/arm64, windows/amd64\n'
  printf -- '- Toolchain: Go 1.27.5, CGO_ENABLED=0, -trimpath -buildvcs=false\n'
  printf '\n## Changes\n\n'
  printf '%s\n' "$CHANGES"
  printf '\n## Verification\n\n'
  printf '%s\n' "$VERIFICATION_SUMMARY"
} >"$TMP_OUT"

mv "$TMP_OUT" "$OUTPUT"
trap - EXIT
printf 'Wrote release notes: %s\n' "$OUTPUT"
