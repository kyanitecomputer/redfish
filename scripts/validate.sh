#!/usr/bin/env bash
#
# validate.sh boots the example BMC server and runs the DMTF Service
# Validator, the Interop Validator (OCP Baseline Hardware Management profile)
# and the Protocol Validator against it. Exits non-zero if the Service or
# Interop Validator reports a failure, or if the Protocol Validator's failures
# differ from the baseline.
#
# Install the validators and the profile first with
# scripts/setup-validators.sh. Reports are written under logs/.
#
# To validate another service, which must be running, set REDFISH_URL, with
# the scheme: nothing is started then. The environment also takes
#
#   REDFISH_USER, REDFISH_PASSWORD  an Administrator; default admin and admin
#   REDFISH_CA_BUNDLE               the PEM file of the CAs that sign the
#                                   service's certificate; required for https
#   REDFISH_BASELINE                the Protocol Validator failures expected
#                                   of that service; default
#                                   scripts/protocol-baseline.txt
#   REDFISH_LOGDIR                  where the reports go; default logs
#
# Usage: scripts/validate.sh
set -euo pipefail

# Paths given in the environment are relative to where it is run, not to the
# repository the script moves to.
for v in REDFISH_CA_BUNDLE REDFISH_BASELINE REDFISH_LOGDIR; do
	[ -z "${!v:-}" ] || export "$v=$(realpath -m "${!v}")"
done

cd "$(dirname "$0")/.."

PORT=8080
EXTERNAL=${REDFISH_URL:+1}
RHOST=${REDFISH_URL:-http://127.0.0.1:${PORT}}
RUSER=${REDFISH_USER:-admin}
RPASS=${REDFISH_PASSWORD:-admin}
LOGDIR=${REDFISH_LOGDIR:-logs}
VENV=third_party/.venv/bin
PROFILE=profiles/OCPBaselineHardwareManagement.v1_1_1.json
BASELINE=${REDFISH_BASELINE:-scripts/protocol-baseline.txt}
CA_ARGS=(--no-cert-check)
if [ -n "${REDFISH_CA_BUNDLE:-}" ]; then
	# The Service and Interop Validators read the bundle through requests.
	export REQUESTS_CA_BUNDLE=${REDFISH_CA_BUNDLE} SSL_CERT_FILE=${REDFISH_CA_BUNDLE}
	CA_ARGS=(--ca-bundle "${REDFISH_CA_BUNDLE}")
fi
case "${RHOST}" in
https://*) [ -n "${REDFISH_CA_BUNDLE:-}" ] || {
	echo "REDFISH_CA_BUNDLE is required for ${RHOST}" >&2
	exit 1
} ;;
esac

export GOWORK=off

if [ ! -x "${VENV}/rf_protocol_validator" ] || [ ! -f "${PROFILE}" ]; then
	echo "validators missing; run scripts/setup-validators.sh first" >&2
	exit 1
fi

if [ -z "${EXTERNAL}" ]; then
	# Refuse to validate whatever else may be listening on the port.
	if curl -fsS -o /dev/null "${RHOST}/redfish/v1" 2>/dev/null; then
		echo "port ${PORT} is already serving Redfish; stop that server first" >&2
		exit 1
	fi

	# Build and start the example server in the background. Running the binary
	# directly (rather than via go run) ensures the trap stops the server itself.
	BIN_DIR=$(mktemp -d)
	go build -o "${BIN_DIR}/bmc" ./examples/bmc
	"${BIN_DIR}/bmc" &
	SERVER_PID=$!
	trap 'kill "${SERVER_PID}" 2>/dev/null || true; rm -rf "${BIN_DIR}"' EXIT
fi

# Wait for the service root to respond.
for _ in $(seq 1 30); do
	if curl -fsS ${REDFISH_CA_BUNDLE:+--cacert "${REDFISH_CA_BUNDLE}"} -o /dev/null "${RHOST}/redfish/v1"; then
		break
	fi
	sleep 0.5
done

status=0

echo "== Redfish Service Validator =="
if ! "${VENV}/rf_service_validator" -r "${RHOST}" -u "${RUSER}" -p "${RPASS}" --authtype Basic \
	--schema_directory SchemaFiles --logdir "${LOGDIR}"; then
	echo "Service Validator: FAILED"
	status=1
fi

echo "== Redfish Interop Validator (OCP Baseline) =="
if ! "${VENV}/rf_interop_validator" -r "${RHOST}" -u "${RUSER}" -p "${RPASS}" --authtype Basic \
	--logdir "${LOGDIR}" "${PROFILE}"; then
	echo "Interop Validator: FAILED"
	status=1
fi

echo "== Redfish Protocol Validator =="
mkdir -p "${LOGDIR}"
REPORT_DIR=$(mktemp -d "${LOGDIR}/protocol-$(date +%Y%m%d-%H%M%S)-XXXX")
# It exits with 1 when an assertion fails, which the baseline decides on
# instead; it writes its reports after all tests, the TSV after the totals in
# results.json.
proto=0
"${VENV}/rf_protocol_validator" -r "${RHOST}" -u "${RUSER}" -p "${RPASS}" "${CA_ARGS[@]}" \
	--report-dir "${REPORT_DIR}" --report-type both || proto=$?
REPORT=$(ls "${REPORT_DIR}"/*.tsv 2>/dev/null | head -1 || true)
# Columns: Assertion, Method, Status code, URI, Result, Message, ...
rows=$([ -n "${REPORT}" ] && awk -F'\t' 'NR > 1 { n[$5]++ }
	END { print n["PASS"] + 0, n["FAIL"] + 0, n["WARN"] + 0, n["NOT_TESTED"] + 0 }' "${REPORT}" || true)
totals=$("${VENV}/python" -c 'import json, sys
c = json.load(open(sys.argv[1]))["TestResults"]["Protocol Validations"]
print(c["pass"], c["fail"], c["warn"], c["skip"])' "${REPORT_DIR}/results.json" 2>/dev/null || true)
if [ "${proto}" -gt 1 ] || [ -z "${totals}" ] || [ "${rows}" != "${totals}" ]; then
	echo "Protocol Validator: incomplete run: exit status ${proto}," \
		"report rows ${rows:-none}, totals ${totals:-none} (pass, fail, warn, not tested)"
	status=1
else
	failed=$(awk -F'\t' 'NR > 1 && $5 == "FAIL" { print $1 }' "${REPORT}" | sort -u)
	passed=$(awk -F'\t' 'NR > 1 && $5 == "PASS" { print $1 }' "${REPORT}" | sort -u)
	# An empty baseline is fine: grep then exits with 1.
	expected=$({ grep -v -e '^#' -e '^[[:space:]]*$' "${BASELINE}" || true; } | sort -u)
	new=$(comm -23 <(echo "${failed}") <(echo "${expected}") | grep . || true)
	# A baseline assertion that was tested and never failed.
	fixed=$(comm -13 <(echo "${failed}") <(echo "${expected}") |
		comm -12 - <(echo "${passed}") | grep . || true)
	if [ -n "${new}" ]; then
		echo "Protocol Validator: FAILED, not in ${BASELINE}:"
		echo "${new}" | sed 's/^/  /'
		status=1
	fi
	if [ -n "${fixed}" ]; then
		echo "Protocol Validator: passes now, remove from ${BASELINE}:"
		echo "${fixed}" | sed 's/^/  /'
		status=1
	fi
	if [ -z "${new}" ] && [ -z "${fixed}" ]; then
		echo "Protocol Validator: failures match ${BASELINE}"
	fi
fi

if [ "${status}" -eq 0 ]; then
	echo "All validators passed."
else
	echo "One or more validators reported failures."
fi
exit "${status}"
