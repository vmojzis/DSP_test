#!/bin/bash

# download and extract policy sources

test -n "${TEST_RPM}"
test -n "${TEST_RPM_VERSION}"
test -n "${TEST_POLICY}"
test -n "${POLICY_TAR}"
test -n "${POLICY_PATH}"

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
	# extract policy sources from tar
	TAR=$(find -type f -name "${POLICY_TAR}")
	if [[ "$TAR" == *\.gz ]]
	then
		# tar.gz
		FILES=$(tar zxvf "${TAR}" "${POLICY_PATH}/${TEST_POLICY}\.*")
	else
		# tar.xz ?
		FILES=$(tar xvf "${TAR}" "${POLICY_PATH}/${TEST_POLICY}\.*")
	fi
fi
# copy policy sources to the test directory
mkdir "${CWD}/policy"
cp ${FILES} "${CWD}/policy"

# download selinux-policy sources

mkdir policy
cd policy
dnf download --source "selinux-policy" --downloaddir "${TMP_DIR}/policy"
# TODO check for multiple policy sources and only use the latest one
rpm2cpio *.src.rpm | cpio -i
rm -rf selinux-policy-contrib*
TAR=$(find -type f -name "selinux-policy-*.tar.gz")
tar zxvf "${TAR}"
SELINUX_POLICY=$(find -type d -name "selinux-policy-*")
mv "${SELINUX_POLICY}" "${CWD}/base-policy"

rm -rf "${TMP_DIR}"
