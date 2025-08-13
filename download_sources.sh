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

dnf download --source "${TEST_RPM_VERSION}" --destdir "${TMP_DIR}"

cd "${TMP_DIR}"

if [ -z "${POLICY_TAR}" ]
then
	# extract sources and run "prep" to apply patches
	# build dependencies should be specified as test dependencies (yum-builddep is wasteful)
	rpmbuild -rp --nodeps --define "_topdir `pwd`" *.src.rpm

	# policy files are located in the upstream tar
	FILES=$(find BUILD -type f -name "${TEST_POLICY}\.te" -o -name "${TEST_POLICY}\.if" -o -name "${TEST_POLICY}\.fc")

	# policy files are located in the distgit (extracted to SOURCES)
	if [ -z "${FILES}" ]
	then
		FILES=$(find SOURCES -type f -name "${TEST_POLICY}\.te" -o -name "${TEST_POLICY}\.if" -o -name "${TEST_POLICY}\.fc")
	fi
else
	rpm2cpio *.src.rpm | cpio -i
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
dnf download --source "selinux-policy" --destdir "${TMP_DIR}/policy"
# TODO check for multiple policy sources and only use the latest one
rpm2cpio *.src.rpm | cpio -i
rm -rf selinux-policy-contrib*
TAR=$(find -type f -name "selinux-policy-*.tar.gz")
tar zxvf "${TAR}"
SELINUX_POLICY=$(find -type d -name "selinux-policy-*")
mv "${SELINUX_POLICY}" "${CWD}/base-policy"

rm -rf "${TMP_DIR}"
