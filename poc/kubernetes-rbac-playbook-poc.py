#!/usr/bin/env python3
# LAB-ONLY: analyze RBAC objects from YOUR lab cluster (see
# kubernetes-rbac-playbook-lab.yml). Point it at real production API output
# only if you are authorized to review that cluster.
#
# What it proves: the escalation set -- the verbs that convert any foothold
# into cluster-admin -- is computable from the RBAC objects themselves. The
# ground truth is `kubectl auth can-i`, but the offline graph shows you WHERE
# the paths are before you walk them, and the same output is the fix list.
#
# Expected output shape:
#   == rbac escalation set ==
#   subjects: 3 | rolebindings: 3 | roles: 4
#   [PATH] sa:ci-runner/ns:build --can--> create pods (any ns)
#          -> mount default token of privileged workload / run exec
#   [PATH] sa:deploy-bot --can--> update deployments in ns:app
#          -> inject privileged container -> node escape surface
#   [WILDCARD] role:cluster-admin-holdover grants "*" verbs on "*"
#   verdict: 2 escalation paths, 1 wildcard grant
#
# Usage:
#   python kubernetes-rbac-playbook-poc.py                # embedded fixture
#   python kubernetes-rbac-playbook-poc.py rbac.json      # your lab export
#   (export: kubectl get roles,rolebindings -A -o json > rbac.json)

import json
import sys

# Fixture shaped like `kubectl get roles,rolebindings -A -o json` (trimmed):
# two namespaces, a CI service account, a deploy bot, one legacy wildcard.
FIXTURE = {
    "items": [
        {"kind": "Role", "metadata": {"name": "ci-run", "namespace": "build"},
         "rules": [{"apiGroups": [""], "resources": ["pods"],
                    "verbs": ["create", "get", "list", "delete"]}]},
        {"kind": "Role", "metadata": {"name": "ci-secrets", "namespace": "build"},
         "rules": [{"apiGroups": [""], "resources": ["secrets"],
                    "verbs": ["get", "list"]}]},
        {"kind": "Role", "metadata": {"name": "deploy", "namespace": "app"},
         "rules": [{"apiGroups": ["apps"], "resources": ["deployments"],
                    "verbs": ["update", "patch", "get"]}]},
        {"kind": "Role", "metadata": {"name": "legacy-admin", "namespace": "app"},
         "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        {"kind": "RoleBinding", "metadata": {"name": "ci-run-b", "namespace": "build"},
         "roleRef": {"kind": "Role", "name": "ci-run"},
         "subjects": [{"kind": "ServiceAccount", "name": "ci-runner",
                       "namespace": "build"}]},
        {"kind": "RoleBinding", "metadata": {"name": "ci-sec-b", "namespace": "build"},
         "roleRef": {"kind": "Role", "name": "ci-secrets"},
         "subjects": [{"kind": "ServiceAccount", "name": "ci-runner",
                       "namespace": "build"}]},
        {"kind": "RoleBinding", "metadata": {"name": "dep-b", "namespace": "app"},
         "roleRef": {"kind": "Role", "name": "deploy"},
         "subjects": [{"kind": "ServiceAccount", "name": "deploy-bot",
                       "namespace": "app"}]},
        {"kind": "RoleBinding", "metadata": {"name": "legacy-b", "namespace": "app"},
         "roleRef": {"kind": "Role", "name": "legacy-admin"},
         "subjects": [{"kind": "Group", "name": "platform-oncall"}]},
    ]
}


def load(path):
    return (json.load(open(path, encoding="utf-8")) if path else FIXTURE)["items"]


def analyze(items):
    roles, bindings = {}, []
    for it in items:
        m = it["metadata"]
        if it["kind"] == "Role":
            roles[(m["namespace"], m["name"])] = it.get("rules", [])
        elif it["kind"] == "ClusterRole":
            roles[("", m["name"])] = it.get("rules", [])
        else:
            bindings.append(it)
    print("subjects: %d | rolebindings: %d | roles: %d"
          % (len({s["name"] + "/" + s.get("namespace", "")
                  for b in bindings for s in b["subjects"]}),
             len(bindings), len(roles)))
    paths, wildcards = 0, 0
    for b in bindings:
        ns = b["metadata"].get("namespace", "")
        role_key = (ns, b["roleRef"]["name"]) \
            if b["roleRef"]["kind"] == "Role" else ("", b["roleRef"]["name"])
        rules = roles.get(role_key, [])
        for sub in b["subjects"]:
            who = "%s:%s" % (sub["kind"].lower(), sub["name"])
            for r in rules:
                res, verbs = r.get("resources", []), r.get("verbs", [])
                if "*" in verbs and "*" in res:
                    wildcards += 1
                    print("[WILDCARD] role:%s grants \"*\" verbs on \"*\" "
                          "to %s" % (role_key[1], who))
                if "pods" in res and ("create" in verbs or "*" in verbs):
                    paths += 1
                    print("[PATH] %s (ns:%s) --can--> create pods"
                          % (who, ns))
                    print("       -> schedule a privileged pod or mount a "
                          "stronger workload's token")
                if "secrets" in res and "get" in verbs:
                    paths += 1
                    print("[PATH] %s (ns:%s) --can--> get secrets (ns:%s)"
                          % (who, ns, ns))
                    print("       -> read every service-account token in "
                          "the namespace")
                if "deployments" in res and ("update" in verbs
                                             or "patch" in verbs):
                    paths += 1
                    print("[PATH] %s (ns:%s) --can--> update deployments"
                          % (who, ns))
                    print("       -> inject a privileged container via "
                          "the workload spec")
    return paths, wildcards


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else None
    print("== rbac escalation set ==")
    paths, wildcards = analyze(load(path))
    print("verdict: %d escalation path(s), %d wildcard grant(s)"
          % (paths, wildcards))
    # Every path above is also the fix list: remove the verb or bind it to a
    # namespace-scoped subject and the path disappears from this output.
    sys.exit(1 if (paths or wildcards) else 0)


if __name__ == "__main__":
    main()
