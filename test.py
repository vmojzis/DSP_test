#!/usr/bin/python3

import parser
import sys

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
				   'Access to restricted types': ({"security_t", "shadow_t", "var_log_t", "user_home_dir_t", "user_home_t", "ssh_home_t"}, ["write", "append"])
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

try:
	cil = parser.parseCil(sys.argv[1])
except IOError as e:
	print(e,file=sys.stderr)
	exit(1)
# 'allow': dictionary: (source,target,class)->{set of permissions}
# 'type': set
# 'typeattribute': set
# 'typeattributeset': dictionary: typeattribute -> {set of types}
# 'typetransition': list of lists [[source_domain, executable_type, class, target_domain],]

errors = []
warnings = []

for key, permset in cil['allow'].items():
	# Neverallow
	# capability and capability2
	if key[2].startswith("capability"):
		for desc, perms in neverallow_cap.items():
			if any(map(lambda p: p in permset, perms)):
				errors.append([desc, ": ", print_allow(key, permset)])

	# permissions
	for desc, perms in neverallow_perm.items():
		if any(map(lambda p: p in permset, perms)):
			errors.append([desc, ": ", print_allow(key, permset)])

	# types (and permissions)
	for desc, (typeset, perms) in neverallow_type.items():
		# target type of the allow rule
		if key[1] in typeset:
			# if perms don't match
			if perms and not any(map(lambda p: p in permset, perms)):
				continue
			errors.append([desc, ": " , print_allow(key, permset)])


for key, permset in cil['allow'].items():
	# Warnings
	if test_writeExecute(permset):
		warnings.append(["Write and execute permissions: ", print_allow(key, permset)])

	# capability and capability2
	if key[2].startswith("capability"):
		for desc, perms in warning_cap.items():
			if any(map(lambda p: p in permset, perms)):
				warnings.append([desc, ": ", print_allow(key, permset)])

# Warnings - attributesets
for desc, attrset in warning_attr.items():
	for attr in cil['typeattributeset'].keys():
		if attr in attrset:
			warnings.append([desc, ": ", "typeattributeset {} ({})".format(attr," ".join(cil['typeattributeset'][attr]))])

# Warnings - transition to unconfined domain
typeattributes = parser.get_attributes()
# set of all types with 'unconfined_domain_type' attribute
unconfined_domains = typeattributes['unconfined_domain_type'] - unconfined_domain_allow
# test if the taget domain of any typetransition rule is unconfined
for typetrans in cil['typetransition']:
	if typetrans[3] in unconfined_domains:
		warnings.append(["Transition to unconfined domain: typetransition {}".format(" ".join(typetrans))])


if errors != []:
	print("Never allow:")
	for e in errors:
		print(*e)

if warnings != []:
	print("Warnings:")
	for w in warnings:
		print(*w)

if not errors and not warnings:
	print("No issues found.")

exit(len(errors))

