#!/usr/bin/python3

import setools
import sexp
import sys

from collections import defaultdict


def get_attributes(policy_path = None):

    policy = setools.SELinuxPolicy(policy_path)

    attributedict = {}

    for attr in policy.typeattributes():
        attributedict[attr.name] = set(attr.expand())

    return attributedict


def sToAllow(rule):
    # transform allow rule from s-expression to list of items
    # [allow, source, target, class, permissions]
    return [*rule[:2], rule[2][0], rule[2][1]]

def _ruleToList(data):
    # Should be passed a rule or a list of rules
    # returns list of rules
    if isinstance(data[0], str):
        return [data]
    else:
        return data

def parseCil(filename):
    txt = open(filename, "r")
    data = sexp.parse(txt.read())


    # Get rid of "booleanif" and "optional" statements encapsulating some of the rules.
    # The encapsulation is recursive -- use stack
    allow = []
    typeattributesets = []
    types = set()
    typeattributes = set()
    typetransitions = []

    stack = data
    skip_statements = {"dontaudit", "roleattributeset", "roletype", "roleattribute", "filecon", "boolean", "typemember", "typealias", "typealiasactual", "rangetransition", "roletransition", "auditallow", "typechange", "roleallow", "role", "userrange", "userlevel", "userrole", "user"}
    while (stack != []):
        item = stack.pop()
        if isinstance(item[0], str):
            # skip unwanted expressions
            if item[0] in skip_statements:
                continue
            elif item[0] == "allow":
                allow.append(item[1:])
            elif item[0] == "type":
                types.add(item[1])
            elif item[0] == "typeattribute":
                typeattributes.add(item[1])
            elif item[0] == "typeattributeset":
                typeattributesets.append(item[1:])
            elif item[0] == "typetransition":
                typetransitions.append(item[1:])
            # remove boolean encapsulation
            elif item[0] == "booleanif":
                stack.extend(item[2][1:])
                if len(item) > 3:
                    stack.extend(item[3][1:])
            # remove optional blocks
            elif item[0] == "optional":
                stack.extend(item[2:])
            #else:
                #print("Unknown policy statement:", item)

        else:
            stack.extend(item)

    # Deduplicate allow rules and combine simillar ones (same source, target and class)
    allow_d = defaultdict(set)
    for a in allow:
        allow_d[(a[0],a[1],a[2][0])].update(set(a[2][1]))

    # Deduplicate typeattributeset rules
    typeattributes_d = defaultdict(set)
    for t in typeattributesets:
        # typeattributeset t[0] t[1]
        # t[1] can be a string (single type) or a list of types
        if isinstance(t[1], str):
            typeattributes_d[t[0]].add(t[1])
        else:
            try:
                typeattributes_d[t[0]].update(t[1])
            except TypeError:
                # ignore special constructs in t[1] such as
                # (and (domain ) (not (unconfined_domain_type )))
                # i.e. the following construct in .te file { domain -unconfined_domain_type }
                pass

    results = {
        'allow': allow_d, # dictionary: (source,target,class)->{set of permissions}
        'type': types, # set
        'typeattribute': typeattributes, # set
        'typeattributeset': typeattributes_d,  # dictionary: typeattribute -> {set of types}
        'typetransition': typetransitions  # list of lists [[source_domain, executable_type, class, target_domain],]
    }

    return results

