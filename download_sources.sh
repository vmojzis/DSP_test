#!/bin/bash

# download and extract policy sources

set -ex

test -n "${TEST_RPM}"
test -n "${TEST_RPM_VERSION}"
test -n "${TEST_POLICY}"

CWD="$(pwd)"
# temporary directory for the src.rpm
TMP_DIR="$(readlink -f "$(mktemp -d tmp.XXXXXXXX)")"

dnf download --source "${TEST_RPM_VERSION}" --downloaddir "${TMP_DIR}"

cd "${TMP_DIR}"

# extract src.rpm
rpm2cpio *.src.rpm | cpio -i

if [ -z "${POLICY_TAR}"]
then
	# no tar
	FILES=$(find -type f -path "${POLICY_PATH}/${TEST_POLICY}\.te" -o -path "${POLICY_PATH}/${TEST_POLICY}\.if" -o -path "${POLICY_PATH}/${TEST_POLICY}\.fc")
else
	# extract policy sources from tar.gz
	TAR=$(find -type f -name "${POLICY_TAR}")
	FILES=$(tar zxvf "${TAR}" "${POLICY_PATH}/${TEST_POLICY}\.*")
	# copy policy sources to the test directory
fi
cp ${FILES} "${CWD}/policy"


rm -rf "${TMP_DIR}"