#!/usr/bin/python3

import parser
import sys
from collections import defaultdict

if len(sys.argv) < 2:
	print("No module file specified!", file=sys.stderr)
	exit(1)

# allow list of unconfined domains (they are commonly transitioned to)
unconfined_domain_allow = {"initrc_t"}

neverallow_perm = {'policy management (permissions)': ["load_policy", "setenforce", "setsecparam"], 'Kernel access': ["sys_module"]}

neverallow_cap = {'policy management (capability)': ["sys_module", "setenforce", "setsecparam"]}

# keys are tuples (<set of target types>, <list of permissions or None>)
neverallow_type = {'Access to kernel types': ({"modules_object_t", "modules_conf_t", "modules_dep_t", "kmod_exec_t", "kmod_exec_t", "kmod_exec_t", "kmod_tmp_t", "boot_t", "system_map_t"}, None),
				   'Access to SELinux types': ({"selinux_config_t", "default_context_t", "file_context_t", "semanage_store_t", "semanage_read_lock_t", "semanage_trans_lock_t", "load_policy_exec_t", "setfiles_exec_t", "checkpolicy_exec_t", "newrole_exec_t", "policy_src_t", "restorecond_exec_t", "run_init_exec_t", "setsebool_exec_t", "semanage_exec_t", "selinux_var_lib_t"}, ["write", "append"]),
				   'Access to restricted types': ({"security_t", "shadow_t", "user_home_dir_t", "user_home_t", "ssh_home_t"}, ["write", "append"])
}

warning_perm = {'Writable and executable memory mapping': ["execheap", "execmem", "execstack", "execmod"],
				'Change process domain any time': ["dyntransition"]
}

warning_cap = {'Policy management (capability)': ["sys_module", "setenforce", "setsecparam"],
			   'Circumventing DAC settings as root (capability)': ["dac_override", "dac_read_search"],
			   'Mapping a low area of the address space (capability)': ["mmap_zero"],
			   'Arbitrary manipulations of process UIDs (capability)': ["cap_setuid"],
			   'Reassociate thread with a namespace (capability)': ["sys_admin"],
			   'Trace arbitrary process (capability)': ["sys_ptrace"],
			   'MAC configuration and state changes (capability)': ["mac_admin"],
			   'Allow operations normally only allowed to owner (capability)': ["cap_fowner"],
			   'Don\'t clear set-user/group-ID after file modification (capability)': ["cap_fsetid"],
}

warning_attr = {'Attributes allowing excessive write access': {"container_runtime_domain", "files_unconfined_type", "unconfined_domain_type", "login_pgm", "container_domain", "svirt_sandbox_domain"},
				'Attributes allowing excessive access': {"container_runtime_domain", "staff_usertype", "user_usertype", "sysadm_usertype", "antivirus_domain", "setfiles_domain", "boinc_domain", "unconfined_domain_type", "user_mail_domain", "virt_domain", "openshift_domain", "sudodomain", "nova_domain", "consolehelper_domain", "xguest_usertype", "tomcat_domain", "guest_usertype", "policy_manager_domain", "container_domain", "svirt_sandbox_domain", "postfix_domain", "telepathy_domain", "pcp_domain", "mailman_domain", "munin_plugin_domain", "systemd_domain", "cups_domain", "seunshare_domain", "wine_domain", "files_unconfined_type"}
}

def print_allow(key, permset):
	return "allow {} {}:{} {{ {} }}".format(key[0], key[1], key[2], " ".join(permset))

def test_writeExecute(permset):
	""" check if permset contains both execute and write/append
	"""
	if "execute" in permset:
		if any(map(lambda p: p in permset, ["write", "append"])):
			return True

	return False


def get_macros(te_source_file):
	""" return a list of all macros used in given .te file
		skipping duplicates
	"""
	import subprocess
	try:
		# Collect SELinux customizations and select the ones that
		# can be reapplied after the upgrade
		out = subprocess.run(['grep', '-E', r'[A-Za-z_]+\(.*\)', te_source_file], capture_output=True, text=True)
		return set(map(lambda s: s.strip(), out.stdout.split('\n')))
	except subprocess.CalledProcessError:
		return []


def get_ignored_types(macros):
	""" return a set of types to be ignored in testing
		because one of commonly used, but powerfull macros was
		applied to them
	"""
	import re

	ignored_macros = ["unconfined_domain", "unconfined_domain_noaudit", "selinux_compute_access_vector", "selinux_compute_create_context", "selinux_compute_relabel_context","selinux_compute_member", "selinux_compute_user_contexts" ]
	# NOTE - should we print the use of above macros as warnings?
	ignored_types = set()

	# <macro name> -> <list of types it was used with>
	macros_dict = defaultdict(list)

	pattern = re.compile(r'([A-Za-z_]+)\((.*)\)')
	for l in macros:
		if not l:
			continue

		m = re.match(pattern, l)
		if not m:
			continue
		else:
			macros_dict[m.group(1)].extend(map(lambda s: s.strip() ,m.group(2).split(',')))

	for m in ignored_macros:
		if m in macros_dict.keys():
			ignored_types.update(macros_dict[m])

	return ignored_types

def get_ignored_rules():
	""" Try to open ignored_rules.conf file and extract
		allow rules to be ignored in testing.
		Return set of rule keys:
		3-touples (<source>,<target>,<class>)
	"""
	ignored_rules = set()
	try:
		with open( "ignore_rules.conf" ) as f :
			# expecting whitespace separated rules in the following format:
			# <source>:<target>:<class>
			for line in f.readlines():
				for rule in line.split():
					rule_split = rule.split(':')
					if len(rule_split) == 3:
						ignored_rules.add((rule_split[0],rule_split[1],rule_split[2]))
	except: # parent of IOError, OSError *and* WindowsError where available
		# ignore missing file
		pass

	if ignored_rules:
		print("Ignoring rules: \n" + '\n'.join(["\tAllow {} {}:{}".format(*r) for r in ignored_rules]))

	return ignored_rules


try:
	# sys.argv[1] -> .cil filename
	cil = parser.parseCil(sys.argv[1])
	# sys.argv[2] -> .te filename
	# Set of types to be ignored in testing because one of commonly used,
	# but powerfull macros was applied to them
	ignored_types = get_ignored_types(get_macros(sys.argv[2]))
	ignored_rules = get_ignored_rules()
except IOError as e:
	print(e,file=sys.stderr)
	exit(1)

# "cil" dictionary structure:
# 'allow': dictionary: (source,target,class)->{set of permissions}
# 'type': set
# 'typeattribute': set
# 'typeattributeset': dictionary: typeattribute -> {set of types}
# 'typetransition': list of lists [[source_domain, executable_type, class, target_domain],]

errors = []
warnings = []

# Neverallow
for key, permset in cil['allow'].items():
	# skip types that where granted any of ignored_macros
	if (key[0] in ignored_types) or (key in ignored_rules):
		continue

	if key[0] == "domain":
		errors.append("Too general allow rule: {}".format(print_allow(key, permset)))

	# capability and capability2
	if key[2].startswith("capability"):
		for desc, perms in neverallow_cap.items():
			if any(map(lambda p: p in permset, perms)):
				errors.append("{}: {}".format(desc, print_allow(key, permset)))

	# permissions
	for desc, perms in neverallow_perm.items():
		if any(map(lambda p: p in permset, perms)):
			errors.append("{}: {}".format(desc, print_allow(key, permset)))

	# types (and permissions)
	for desc, (typeset, perms) in neverallow_type.items():
		# target type of the allow rule
		if key[1] in typeset:
			# if perms don't match
			if perms and not any(map(lambda p: p in permset, perms)):
				continue
			errors.append("{}: {}".format(desc, print_allow(key, permset)))


for key, permset in cil['allow'].items():
	if (key[0] in ignored_types) or (key in ignored_rules):
		continue

	# Warnings
	if test_writeExecute(permset):
		warnings.append("Write and execute permissions: {}".format(print_allow(key, permset)))

	# capability and capability2
	if key[2].startswith("capability"):
		for desc, perms in warning_cap.items():
			if any(map(lambda p: p in permset, perms)):
				warnings.append("{}: {}".format(desc, print_allow(key, permset)))

# Warnings - attributesets
for desc, attrset in warning_attr.items():
	for attr in cil['typeattributeset'].keys():
		if attr in attrset:
			# skip ignored_types
			types = (cil['typeattributeset'][attr] - ignored_types)
			if types:
				warnings.append("{}: typeattributeset {} ({})".format(desc, attr," ".join(types)))

# Warnings - transition to unconfined domain
typeattributes = parser.get_attributes()
# set of all types with 'unconfined_domain_type' attribute
unconfined_domains = typeattributes['unconfined_domain_type'] - unconfined_domain_allow
# test if the taget domain of any typetransition rule is unconfined
for typetrans in cil['typetransition']:
	if typetrans[3] in unconfined_domains and typetrans[3] not in ignored_types:
		warnings.append("Transition to unconfined domain: typetransition {}".format(" ".join(typetrans)))

# filter out errors and warnings that have to do with ignored_types
#errors = list(filter(lambda i: all(map(lambda t: t not in i, ignored_types)), errors))
#warnings = list(filter(lambda i: all(map(lambda t: t not in i, ignored_types)), warnings))


if errors != []:
	print("Never allow:")
	for e in errors:
		print(e)

if warnings != []:
	print("Warnings:")
	for w in warnings:
		print(w)

if not errors and not warnings:
	print("No issues found.")

exit(len(errors))
