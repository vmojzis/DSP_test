#!/bin/bash

# download and extract policy sources

test -n "${TEST_RPM}"
test -n "${TEST_RPM_VERSION}"
test -n "${TEST_POLICY}"
test -n "${POLICY_TAR}"
test -n "${POLICY_PATH}"
test -n "${SELINUX_POLICY_VERSION}"

CWD="$(pwd)"
# temporary directory for the src.rpm
TMP_DIR="$(readlink -f "$(mktemp -d tmp.XXXXXXXX)")"

dnf download --source "${TEST_RPM_VERSION}" --downloaddir "${TMP_DIR}"

cd "${TMP_DIR}"

# extract src.rpm
rpm2cpio *.src.rpm | cpio -i

if [ -z "${POLICY_TAR}" ]
then
	# no tar
	FILES=$(find -type f -path "${POLICY_PATH}/${TEST_POLICY}\.te" -o -path "${POLICY_PATH}/${TEST_POLICY}\.if" -o -path "${POLICY_PATH}/${TEST_POLICY}\.fc")
else
	# extract policy sources from tar.gz
	TAR=$(find -type f -name "${POLICY_TAR}")
	FILES=$(tar zxvf "${TAR}" "${POLICY_PATH}/${TEST_POLICY}\.*")
	# copy policy sources to the test directory
fi
mkdir "${CWD}/policy"
cp ${FILES} "${CWD}/policy"

# download selinux-policy sources

mkdir policy
cd policy
dnf download --source "${SELINUX_POLICY_VERSION}" --downloaddir "${TMP_DIR}/policy"
rpm2cpio *.src.rpm | cpio -i
rm -rf selinux-policy-contrib*
TAR=$(find -type f -name "selinux-policy-*.tar.gz")
tar zxvf "${TAR}"
SELINUX_POLICY=$(find -type d -name "selinux-policy-*")
mv "${SELINUX_POLICY}" "${CWD}/base-policy"

#TEST_RPM=zabbix-selinux TEST_RPM_VERSION=zabbix-selinux-5.0.3-2.fc34 TEST_POLICY=zabbix SELINUX_POLICY_VERSION=selinux-policy-3.14.7-4.fc34 POLICY_PATH=. ./download_sources.sh

rm -rf "${TMP_DIR}"