#!/bin/bash
# vim: dict=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   runtest.sh of /CoreOS/selinux-policy/Regression/pam_timestamp-and-related
#   Description: Does SELinux cooperate with pam_timestamp_check and pam_timestamp.so?
#   Author: Milos Malik <mmalik@redhat.com>
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2020 Red Hat, Inc. All rights reserved.
#
#   This copyrighted material is made available to anyone wishing
#   to use, modify, copy, or redistribute it subject to the terms
#   and conditions of the GNU General Public License version 2.
#
#   This program is distributed in the hope that it will be
#   useful, but WITHOUT ANY WARRANTY; without even the implied
#   warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
#   PURPOSE. See the GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public
#   License along with this program; if not, write to the Free
#   Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
#   Boston, MA 02110-1301, USA.
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# Include Beaker environment
. /usr/bin/rhts-environment.sh || exit 1
. /usr/share/beakerlib/beakerlib.sh || exit 1

#TEST_RPM="usbguard-selinux"
#TEST_POLICY="usbguard"

if [ -z "${TEST_RPM+set}" ];
then RPM="no_package_specified"
else RPM=${TEST_RPM}
fi

if [ -z "${TEST_POLICY+set}" ];
then POLICY="no_policy_specified"
else POLICY=${TEST_POLICY}
fi

rlJournalStart
    rlPhaseStartSetup
        rlRun "rlImport 'selinux-policy/common'"
        rlSESatisfyRequires
        rlAssertRpm selinux-policy
        rlAssertRpm selinux-policy-targeted
        rlAssertRpm ${RPM}
        pushd test
        TEST_RPM_VERSION=$(rpm -qa ${RPM})
        export TEST_RPM_VERSION=${TEST_RPM_VERSION%.noarch}
        echo "Downloading src rpm for ${TEST_RPM_VERSION}"
        rlRun "./download_sources.sh"
        rlSESetEnforce
        rlSEStatus
        rlSESetTimestamp
    rlPhaseEnd

    rlPhaseStartTest "Testing DSP module"
        rlRun "semodule -lfull | grep ${POLICY}"
        rlRun "semodule -X 200 --cil -E ${POLICY}"
        rlRun "python3 test.py ${POLICY}.cil policy/${POLICY}.te"
    rlPhaseEnd

    rlPhaseStartCleanup
        rlSECheckAVC
    rlPhaseEnd
rlJournalPrintText
rlJournalEnd

