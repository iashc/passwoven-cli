#!/bin/sh
# Usage: ./release.sh <version> [--publish]
#
# Builds dist/passwoven-<version>-aarch64-apple-darwin.tar.gz and its Homebrew formula.
# --publish also tags the commit, creates the GitHub release and updates iashc/tap.

set -eu

version="${1:-}"
publish="${2:-}"
if ! echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { [ -n "$publish" ] && [ "$publish" != --publish ]; }; then
  sed -n '2,5s/^# \{0,1\}//p' "$0" >&2
  exit 2
fi
cd "$(dirname "$0")"
repo=iashc/passwoven-cli
tag="v$version"
name="passwoven-$version-aarch64-apple-darwin"

if [ "$publish" ]; then
  tap="$(brew --repository iashc/tap)"
  [ -z "$(git status --porcelain)" ] || { echo "Commit your changes first." >&2; exit 1; }
  git fetch --quiet origin main
  git merge-base --is-ancestor HEAD origin/main || { echo "Push this commit to main first." >&2; exit 1; }
  [ "$(gh repo view $repo --json visibility --jq .visibility)" = PUBLIC ] || { echo "$repo is private: Homebrew could not download the release." >&2; exit 1; }
  [ -z "$(git -C "$tap" status --porcelain)" ] || { echo "Commit the changes in $tap first." >&2; exit 1; }
  git -C "$tap" pull --quiet --ff-only
fi

go vet ./...
go test ./...

rm -rf dist
mkdir -p "dist/$name"
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/$name/passwoven" .
cp LICENSE "dist/$name/LICENSE"
{
  echo "passwoven includes the Go standard library, golang.org/x/sys and golang.org/x/term, under this license:"
  echo
  cat "$(go list -m -f '{{.Dir}}' golang.org/x/term)/LICENSE"
} > "dist/$name/NOTICE"
tar -czf "dist/$name.tar.gz" -C "dist/$name" passwoven LICENSE NOTICE
sha256="$(shasum -a 256 "dist/$name.tar.gz" | cut -d ' ' -f 1)"

cat > dist/passwoven.rb <<FORMULA
class Passwoven < Formula
  desc "Let scripts and coding agents use passwords by name"
  homepage "https://github.com/$repo"
  url "https://github.com/$repo/releases/download/$tag/$name.tar.gz"
  version "$version"
  sha256 "$sha256"
  license "MIT"

  depends_on arch: :arm64
  depends_on :macos

  def install
    bin.install "passwoven"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/passwoven --version")
  end
end
FORMULA
ls -l "dist/$name/passwoven" "dist/$name.tar.gz" dist/passwoven.rb

if [ "$publish" ]; then
  git tag "$tag"
  git push origin "$tag"
  gh release create "$tag" "dist/$name.tar.gz" --repo $repo --verify-tag --title "$tag" --generate-notes
  cp dist/passwoven.rb "$tap/Formula/passwoven.rb"
  git -C "$tap" add Formula/passwoven.rb
  git -C "$tap" commit --quiet -m "Update passwoven to $version"
  git -C "$tap" push
fi
