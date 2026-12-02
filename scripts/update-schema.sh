#!/usr/bin/env bash
#
# update-schema.sh replaces the vendored CSDL under schema/csdl with the one
# of a DMTF Redfish release, records the release in schema/VERSION and
# regenerates the gen package.
#
# The files come from the GitHub mirror of the DMTF publications
# (DMTF/Redfish-Publications), whose release tags carry the CSDL of the
# DSP8010 schema bundle of the same name. Only the csdl directory is fetched.
#
# Usage: scripts/update-schema.sh RELEASE    (for example 2026.2)
set -euo pipefail

if [ "$#" -ne 1 ] || ! [[ "$1" =~ ^[0-9]{4}\.[0-9]+$ ]]; then
	echo "usage: $0 RELEASE   (a DMTF release such as 2026.2)" >&2
	exit 2
fi
RELEASE=$1
REPO=https://github.com/DMTF/Redfish-Publications.git

cd "$(dirname "$0")/.."

TMP=$(mktemp -d)
trap 'rm -rf "${TMP}"' EXIT

git -c advice.detachedHead=false clone --quiet --depth 1 --branch "${RELEASE}" --filter=blob:none --sparse \
	"${REPO}" "${TMP}/pub"
git -C "${TMP}/pub" sparse-checkout set csdl

count=$(find "${TMP}/pub/csdl" -name '*.xml' | wc -l)
if [ "${count}" -eq 0 ]; then
	echo "release ${RELEASE} has no CSDL files" >&2
	exit 1
fi

# Copy next to the old files first, so that a failed copy leaves them as
# they were.
rm -rf schema/csdl.new
mkdir schema/csdl.new
cp "${TMP}"/pub/csdl/*.xml schema/csdl.new/
rm -rf schema/csdl
mv schema/csdl.new schema/csdl
echo "DSP8010_${RELEASE}" >schema/VERSION

export GOWORK=off
go generate ./gen

echo "schema/csdl: ${count} files from DSP8010 ${RELEASE}; gen regenerated."
