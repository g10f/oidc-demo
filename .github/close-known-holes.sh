#!/bin/bash
# Raises the Python packages that have a known security hole, and only those, to the newest version of their release line:
# the same major version, for Django and Wagtail the same feature release (e.g. 5.2.x). Everything else stays for a
# decision by hand.
# On purpose without the waiting time of dependabot.yml: here an open hole is the greater risk.
# Changes the files in requirements/, commits nothing. Called by release.yaml; needs pip-audit, pip-tools and jq.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! git diff --quiet HEAD -- requirements; then
    echo "There are uncommitted changes in requirements/, they would be mixed up with the updates." >&2
    exit 1
fi

# Writes "name version number-of-holes" for every package with a hole.
find_holes() {
    local audit
    # Exit code 1 means "holes found", but also any error. Only a complete answer lists the packages.
    audit=$(pip-audit --requirement requirements/base.txt --no-deps --disable-pip --strict --vulnerability-service osv \
        --format json --progress-spinner off) || true
    if ! jq --exit-status '.dependencies | length > 0' <<< "$audit" > /dev/null; then
        echo "pip-audit did not work, see the messages above." >&2
        return 1
    fi
    jq --raw-output '.dependencies[] | select(.vulns | length > 0) | "\(.name) \(.version) \(.vulns | length)"' <<< "$audit"
}

count() {
    awk '{ sum += $3 } END { print sum + 0 }' <<< "$1"
}

before=$(find_holes)
if [ -z "$before" ]; then
    echo "No known holes."
    exit 0
fi
echo "Known holes (package, version, number):"
echo "$before"

upgrades=()
pinned=()
while read -r name version _; do
    IFS=. read -r major minor _ <<< "$version"
    if [ "$name" = django ] || [ "$name" = wagtail ]; then
        upgrades+=(--upgrade-package "$name<$major.$((minor + 1))")
    else
        upgrades+=(--upgrade-package "$name<$((major + 1))")
    fi
    # A version that is fixed in base.in has to be opened for pip-compile, it gets the new one below.
    if grep --quiet --ignore-case "^$name==" requirements/base.in; then
        pinned+=("$name")
        sed -i -E "s/^($name)==.*/\1/I" requirements/base.in
    fi
done <<< "$before"

pip-compile --quiet --strip-extras --output-file=requirements/base.txt "${upgrades[@]}" requirements/base.in
for name in "${pinned[@]}"; do
    sed -i -E "s/^$name$/$(grep "^$name==" requirements/base.txt)/I" requirements/base.in
done
pip-compile --quiet --strip-extras --output-file=requirements/dev.txt "${upgrades[@]}" requirements/dev.in

after=$(find_holes)
if [ "$(count "$after")" -ge "$(count "$before")" ]; then
    git checkout --quiet -- requirements
fi
if [ -n "$after" ]; then
    echo "::warning::Still open, no version of the same release line closes them: $(echo "$after" | cut -d' ' -f1,2 | paste -sd,)"
fi
