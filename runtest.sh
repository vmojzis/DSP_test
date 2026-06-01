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

if [ -z "${SELINT_ARGS+set}" ];
then SELINT_ARGS_=""
else SELINT_ARGS_=${SELINT_ARGS}
fi

rlJournalStart
    rlPhaseStartSetup
        rlAssertRpm selinux-policy
        rlAssertRpm selinux-policy-targeted
        rlAssertRpm ${RPM}
        TEST_RPM_VERSION=$(rpm -qa ${RPM})
        export TEST_RPM_VERSION=${TEST_RPM_VERSION%.noarch}
        if [ ! -z "$IGNORE_RULES" ]; then
          echo "$IGNORE_RULES" > ignore_rules.conf;
          rlRun "echo 'Ignoring the following rules: $IGNORE_RULES'"
        fi
        # Add repo containing latest packages built in koji (to get the latest selinux-policy)
        if rlIsFedora; then
            KOJI_BASEURL="https://kojipkgs.fedoraproject.org/repos/f$(beakerlib-lsb_release -rs)-build/latest/src/"
            #TODO - add similar repository in epel
            #The following epel link does not work since there is no /src repository yet
            #KOJI_BASEURL="https://kojipkgs.fedoraproject.org/repos/epel$(beakerlib-lsb_release -rs | cut -d '.' -f 1)-build/latest/src/"
            cat <<EOF > /etc/yum.repos.d/koji-latest.repo
[koji-latest-repo]
name=koji-latest
baseurl=${KOJI_BASEURL}
enabled=1
gpgcheck=0
EOF
        fi
        echo "Downloading src rpms for ${TEST_RPM_VERSION} and selinux-policy"
        rlRun "./download_sources.sh"
        # enable copr repo containing SELint
        if ! rlIsFedora ; then
                dnf copr enable vmojzis/SELinux -y
        fi
        rlRun "dnf install selint -y"
        rlRun "ls policy"
        rlRun "sestatus"
        OUTPUT_FILE=`mktemp`
    rlPhaseEnd

    rlPhaseStartTest "Unsound/dangerous policy practices"
        rlRun "semodule -lfull | grep ${POLICY}"
        rlRun "semodule -X 200 --cil -E ${POLICY}"
        rlRun "python3 test.py ${POLICY}.cil policy/${POLICY}.te"
    rlPhaseEnd

    rlPhaseStartTest "SELint static analysis"
        # exclution reasons:
        # E-005 - selint does not understand aliases and reports their usage with "Nonexistent type"
        # W-004 - unescaped "." before extensions are commonly used in distribution policycap
        # W-005 - interfaces from base policy are reported
        # W-010 - selint does not process selinux-policy-contrib
        # S-001 - optional_policy blocks are used instead of calling DSP interfaces in system policy
        # S-010 - macros loosening the policy are suggested
        rlRun "selint -s -r -d E-005 -d W-004 -d W-005 -d W-010 -d S-001 -d S-010 ${SELINT_ARGS_} --context=base-policy policy/${POLICY}.fc policy/${POLICY}.te 2>&1 | tee ${OUTPUT_FILE}"
        # test that no issues where found by selint (ignoring F-002: Internal error in SELint)
        rlRun "grep -v 'F-002' '${OUTPUT_FILE}'" 1
    rlPhaseEnd

    rlPhaseStartCleanup
        rlRun "rm -rf ${POLICY}.cil policy base-policy /etc/yum.repos.d/koji-latest.repo"
    rlPhaseEnd
rlJournalPrintText
rlJournalEnd
