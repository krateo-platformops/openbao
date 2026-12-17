#!/bin/sh
# Copy the chart to a temp dir with the CHART_VERSION placeholder stamped (helm refuses a non-semver
# version) and print the path. Used by hack/test.sh; never dirties the working tree.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
cp -R "$here/helm/openbao" "$tmp/openbao"
sed -i.bak 's/CHART_VERSION/0.0.0-ci/g' "$tmp/openbao/Chart.yaml" "$tmp/openbao/values.yaml"
rm -f "$tmp"/openbao/*.bak
echo "$tmp/openbao"
