#!/usr/bin/env bash
# Cut and optionally push a WyTunnel release tag (vX.Y.Z).
# Synchronizes crate versions in wytunnel/Cargo.toml and wytunnel-faketcp/Cargo.toml,
# verifies formatting, commits if Cargo files changed, and creates an annotated tag.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/release.sh <vX.Y.Z> [--push] [--dry-run]

Options:
  --push      Push main and tag <vX.Y.Z> to origin (triggers GitHub Release workflow)
  --dry-run   Print planned actions without mutating git or Cargo files
EOF
}

if [ "$#" -lt 1 ]; then
  usage >&2
  exit 2
fi

TAG="$1"
shift
PUSH=0
DRY_RUN=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --push) PUSH=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! "$TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?)$ ]]; then
  echo "Error: release tag must match vX.Y.Z (e.g. v0.1.0), got '$TAG'" >&2
  exit 2
fi
VERSION="${BASH_REMATCH[1]}"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [ "$DRY_RUN" -eq 0 ]; then
  branch="$(git rev-parse --abbrev-ref HEAD)"
  if [ "$branch" != "main" ]; then
    echo "Error: releases must be cut from 'main' (currently on '$branch')" >&2
    exit 1
  fi
  if [ -n "$(git status --porcelain)" ]; then
    echo "Error: working tree is not clean; commit or stash changes first" >&2
    exit 1
  fi
fi

if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  echo "Error: tag '${TAG}' already exists locally" >&2
  exit 1
fi
if git ls-remote --tags origin "refs/tags/${TAG}" | grep -q .; then
  echo "Error: tag '${TAG}' already exists on origin" >&2
  exit 1
fi

if [ "$PUSH" -eq 1 ] && [ ! -f ".github/workflows/release.yml" ]; then
  echo "Error: .github/workflows/release.yml is not present in the repo yet." >&2
  echo "Activate the workflows once (requires GitHub token 'workflow' scope):" >&2
  echo "  gh auth refresh -s workflow" >&2
  echo "  mkdir -p .github/workflows && cp ci-templates/workflows/*.yml .github/workflows/" >&2
  echo "  git add .github/workflows && git commit -m 'ci: enable CI and release workflows' && git push origin main" >&2
  exit 1
fi

if [ "$DRY_RUN" -eq 1 ]; then
  cat <<EOF
[dry-run] WyTunnel release plan
  tag              = ${TAG}
  crate_version    = ${VERSION}
  cargo_manifests  = wytunnel/Cargo.toml, wytunnel-faketcp/Cargo.toml
  workflows_active = $([ -f .github/workflows/release.yml ] && echo yes || echo no)
  push             = ${PUSH}
EOF
  exit 0
fi

python3 - "$VERSION" wytunnel/Cargo.toml wytunnel-faketcp/Cargo.toml <<'PY'
import re
import sys
from pathlib import Path

version = sys.argv[1]
for manifest in sys.argv[2:]:
    p = Path(manifest)
    text = p.read_text(encoding="utf-8")
    updated, n = re.subn(
        r'^version = "[^"]+"',
        f'version = "{version}"',
        text,
        count=1,
        flags=re.MULTILINE,
    )
    if n != 1:
        raise SystemExit(f"Failed to update package version in {manifest}")
    # The dependency on the other crate has to allow its new version
    updated, n = re.subn(
        r'^(wytunnel-faketcp = \{[^}\n]*\bversion = ")[^"]+"',
        rf'\g<1>{version}"',
        updated,
        flags=re.MULTILINE,
    )
    if p.parent.name == "wytunnel" and n < 1:
        raise SystemExit(f"Failed to update the wytunnel-faketcp requirement in {manifest}")
    p.write_text(updated, encoding="utf-8")
PY

# Updates Cargo.lock, and stops here if the versions do not fit together
cargo check --workspace
cargo check --workspace --locked
cargo fmt --all --check

if [ -n "$(git status --porcelain wytunnel/Cargo.toml wytunnel-faketcp/Cargo.toml Cargo.lock)" ]; then
  git add wytunnel/Cargo.toml wytunnel-faketcp/Cargo.toml Cargo.lock
  git commit -m "chore(release): ${TAG}"
fi

git tag -a "$TAG" -m "Release ${TAG}"
echo "Created tag ${TAG}."

if [ "$PUSH" -eq 1 ]; then
  git push origin main
  git push origin "$TAG"
  echo "Pushed main and ${TAG} to origin; GitHub Actions will publish the release assets and SHA256SUMS."
else
  echo "Run 'git push origin main && git push origin ${TAG}' (or re-run with --push) to publish."
fi
