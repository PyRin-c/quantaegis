#!/usr/bin/env bash
set -euo pipefail

# Cargo resolves dependencies and publishes in topological order.
packages=(
  quantaegis-core
  quantaegis-sha3
  quantaegis-ml-kem
  quantaegis-ml-dsa
  quantaegis-slh-dsa
  quantaegis-hybrid
  quantaegis-sdk
)
package_args=()
for package in "${packages[@]}"; do
  package_args+=(-p "$package")
done

case "${1:-}" in
  dry-run)
    shift
    for package in "${packages[@]}"; do
      cmp LICENSE "crates/$package/LICENSE"
    done
    cargo publish --registry crates-io --locked --dry-run "${package_args[@]}" "$@"
    ;;
  publish)
    cargo publish --registry crates-io --locked "${package_args[@]}"
    ;;
  baseline|semver)
    # Stable tags follow vX.Y.Z. Ignore the current tag on a release run.
    tags=$(git tag --merged HEAD --sort=-version:refname)
    baseline=""
    for tag in $tags; do
      if [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "refs/tags/$tag" != "${GITHUB_REF:-}" ]]; then
        baseline="$tag"
        break
      fi
    done
    if [[ -z "$baseline" ]]; then
      echo "No previous stable tag found. Fetch the repository history and tags." >&2
      exit 1
    fi
    if [[ "$1" == "baseline" ]]; then
      echo "$baseline"
    else
      cargo semver-checks check-release --baseline-rev "$baseline" --all-features "${package_args[@]}"
    fi
    ;;
  *)
    echo "Usage: bash .github/scripts/release-crates.sh {dry-run|semver|publish}" >&2
    exit 2
    ;;
esac
