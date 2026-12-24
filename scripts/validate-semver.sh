#!/usr/bin/env bash
# Validate a release tag against strict SemVer 2.0.0 with a mandatory lowercase
# 'v' prefix. Supported format:
#   vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
# - MAJOR/MINOR/PATCH are non-negative integers without leading zeros.
# - PRERELEASE is dot-separated identifiers [0-9A-Za-z-]+; purely numeric
#   identifiers must not have leading zeros.
# - BUILD is dot-separated identifiers [0-9A-Za-z-]+ (leading zeros allowed).
# - Build metadata is accepted in git tags but ignored for precedence.
#
# Exit codes:
#   validate mode: 0 valid (prints tag), 1 invalid, 2 usage error
#   --is-prerelease: 0 valid and prerelease, 1 valid without prerelease,
#                    2 invalid or usage error
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/validate-semver.sh <tag>
  scripts/validate-semver.sh --is-prerelease <tag>

Supported release tags: vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
Examples: v1.2.3, v0.1.0-rc.1, v2.0.0-beta.2+build.7
EOF
}

MODE=validate
if [[ $# -eq 0 ]]; then
  usage >&2
  exit 2
fi
case "$1" in
  -h|--help) usage; exit 0 ;;
  --is-prerelease)
    MODE=prerelease
    shift
    if [[ $# -ne 1 ]]; then usage >&2; exit 2; fi
    TAG="$1"
    ;;
  --)
    shift
    if [[ $# -ne 1 ]]; then usage >&2; exit 2; fi
    TAG="$1"
    ;;
  -*)
    echo "error: unknown option: $1" >&2
    usage >&2
    exit 2
    ;;
  *)
    if [[ $# -ne 1 ]]; then usage >&2; exit 2; fi
    TAG="$1"
    ;;
esac

invalid() {
  echo "error: invalid semver tag: ${TAG} ($1)" >&2
  if [[ "$MODE" == "prerelease" ]]; then
    exit 2
  fi
  exit 1
}

[[ -n "$TAG" ]] || invalid "empty tag"
# Reject embedded whitespace/newlines explicitly (bash regex $ can match before a
# trailing newline).
if [[ "$TAG" == *$'\n'* || "$TAG" == *[[:space:]]* ]]; then
  invalid "whitespace is not allowed"
fi

SEMVER_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$TAG" =~ $SEMVER_RE ]]; then
  invalid "expected vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]"
fi

# Strip optional build metadata, then validate prerelease numeric identifiers.
WITHOUT_BUILD="${TAG%%+*}"
HAS_PRERELEASE=0
if [[ "$WITHOUT_BUILD" == *-* ]]; then
  HAS_PRERELEASE=1
  PRERELEASE="${WITHOUT_BUILD#*-}"
  IFS='.' read -r -a IDS <<<"$PRERELEASE"
  for id in "${IDS[@]}"; do
    if [[ "$id" =~ ^[0-9]+$ ]] && [[ "$id" != "0" && "$id" == 0* ]]; then
      invalid "numeric prerelease identifier has a leading zero: ${id}"
    fi
  done
fi

if [[ "$MODE" == "prerelease" ]]; then
  if [[ "$HAS_PRERELEASE" -eq 1 ]]; then
    exit 0
  fi
  exit 1
fi

printf '%s\n' "$TAG"
