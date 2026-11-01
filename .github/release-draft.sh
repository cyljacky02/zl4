#!/usr/bin/env bash
# Creates release.yml's draft release for a version tag, with the given files
# attached.
#
# It refuses when any release, draft or published, already names the tag:
# `gh release create --draft` makes another draft for a tag rather than refuse
# (cli/cli#9367), so a re-run would otherwise add one. If creating it fails,
# it deletes the drafts that name the tag. Those are this run's: none existed
# when it began, and release.yml runs one release per tag at a time. It never
# deletes a published release. Self-test: release-draft-test.sh.
#
#   .github/release-draft.sh <owner/repo> <tag> <version> <notes file> <file>...
set -euo pipefail

repo=$1 tag=$2 version=$3 notes=$4
shift 4

# "<id> <draft>" for each release, draft or published, that names the tag.
for_tag() {
  gh api --paginate "repos/$repo/releases?per_page=100" \
    --jq '.[] | "\(.tag_name) \(.id) \(.draft)"' |
    awk -v tag="$tag" '$1 == tag { print $2, $3 }'
}

existing=$(for_tag)
if [ -n "$existing" ]; then
  echo "::error::a release already names $tag (id, draft: ${existing//$'\n'/; }). Delete it or publish it by hand; this step does not replace one."
  exit 1
fi

flags=(--draft --verify-tag --title "zl4 $version" --notes-file "$notes")
case $version in
  *-*) flags+=(--prerelease) ;;
esac
if ! gh release create "$tag" --repo "$repo" "${flags[@]}" "$@"; then
  echo "::error::creating the draft release for $tag failed; deleting the drafts it left"
  for_tag | while read -r id draft; do
    if [ "$draft" = true ]; then
      gh api -X DELETE "repos/$repo/releases/$id" > /dev/null ||
        echo "::warning::could not delete draft release $id"
    fi
  done
  exit 1
fi

# Exactly one release now names the tag: this run's draft, with every file.
made=$(for_tag)
if [ "$(printf '%s\n' "$made" | grep -c .)" != 1 ] || [ "${made#* }" != true ]; then
  echo "::error::expected one draft release naming $tag, found (id, draft): ${made//$'\n'/; }"
  exit 1
fi
id=${made% *}
have=$(gh api "repos/$repo/releases/$id/assets" --jq '.[].name' | sort)
want=$(for file; do basename "$file"; done | sort)
if [ "$have" != "$want" ]; then
  echo "::error::draft release $id has assets [${have//$'\n'/ }], expected [${want//$'\n'/ }]"
  exit 1
fi
echo "draft release $id for $tag, with ${have//$'\n'/ }"
