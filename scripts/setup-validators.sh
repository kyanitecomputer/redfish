#!/usr/bin/env bash
#
# setup-validators.sh installs what scripts/validate.sh needs: the DMTF
# validators pinned in scripts/validators.txt, in a Python venv at
# third_party/.venv, and the OCP Baseline Hardware Management profile at
# profiles/. Both directories are ignored by git. Running it again updates
# them.
#
# Usage: scripts/setup-validators.sh
set -euo pipefail

cd "$(dirname "$0")/.."

# The profile at a fixed commit of the OCP repository.
PROFILE=OCPBaselineHardwareManagement.v1_1_1.json
PROFILE_URL=https://raw.githubusercontent.com/opencomputeproject/HWMgmt-OCP-Profiles/ed8ad669df0c28106ec55c43f3a01abf8f6da29c/${PROFILE}

PYTHON=${PYTHON:-python3}
if [ ! -x third_party/.venv/bin/python ]; then
	"${PYTHON}" -m venv third_party/.venv
fi
third_party/.venv/bin/python -m pip install --quiet --disable-pip-version-check \
	-r scripts/validators.txt

mkdir -p profiles
curl -fsSL -o "profiles/${PROFILE}" "${PROFILE_URL}"

echo "Validators installed in third_party/.venv; profile in profiles/${PROFILE}."
