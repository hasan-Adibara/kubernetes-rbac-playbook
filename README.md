# Kubernetes RBAC Playbook

A pentest-side playbook for reviewing Kubernetes authorization: RBAC bindings, service accounts, admission controls, and the node-level seams that decide whether one compromised pod is an incident or a footnote. I wrote it because "RBAC review" in most reports means grepping ClusterRoleBindings, which finds the least interesting half of the problem.

## Where the defaults hurt you

Out of the box, every pod gets a service account token mounted, the default service account in each namespace has no special rights (good), and nobody audits which workloads deviate (bad). The first real question is which pods carry tokens with cluster-scope power: check `automountServiceAccountToken` across workload specs and map each mounted SA to its RoleBindings. Helm charts and vendor operators are repeat offenders - I have lost count of monitoring and CI agents shipped with `ClusterRole` granting `get/list/watch` on `secrets` cluster-wide because the chart author wanted a convenient demo path. From there, one RCE in the monitored app reads every secret in the cluster, and the "compromised pod" becomes the whole cluster.

## How I approach it

From any pod context you hold,

`kubectl auth can-i --list` is the ground truth, not the manifests; run it for both the namespace and cluster scope. Then enumerate outwards: `kubectl get clusterrolebindings,rolebindings -A -o json` and resolve every subject. Flag bindings to `system:` groups (especially `system:masters` and anything granting `system:authenticated`), wildcard verbs or resources, and any binding granting verbs on `secrets`, `pods/exec`, `pods`, or `serviceaccounts/token`. The escalation set I test, in order: create pods (run privileged or with hostPath), `pods/exec` into a privileged pod, `serviceaccounts/token` or TokenRequest for any SA with better bindings, and read of secrets in namespaces holding operator credentials. Each one gets a minimal proof, not a spray.

## Admission control and the seams

RBAC does not cover RBAC answers "may this principal ask the API for X". It does not answer "is this pod safe to run". That is Pod Security Admission (or, in older estates, nothing - the PSPs were removed in 1.25 and many clusters replaced them with silence). Check PSA labels per namespace, mutating webhooks, and whether anyone enforces image provenance. The kubelet is the other seam: 10250 with anonymous or weak auth, `--read-only-port` 10255 left open, and nodes reachable from pod networks turn RBAC into a bypassable formality. I treat node access findings as cluster findings and say so in the report.

## What scanners miss

Scanners check static configuration and miss token projection and expiry behavior: projected tokens with long validity and no audience restriction outlive the pod and get scraped into application logs, where I have recovered them. They also miss the human workflow around RBAC: who can edit the manifests that create bindings (that is a GitOps supply-chain question), and whether `get secrets` is genuinely needed or just habitually granted by a platform team baseline. Interview the platform team with the binding list on screen; half the bindings vanish on the spot when someone has to say out loud why they exist.

## Detection and reporting angle Report

each escalation chain with the exact binding that permits it, the workload that carries the token, and the destination data. Recommendations in priority order: stop automounting tokens where unused, bound SA tokens to workloads that need them, replace cluster- wide secret read with namespace-scoped or field-scoped roles, and enforce PSA at namespace level with audit mode first. For detection, point at Kubernetes audit logs: `create` on `serviceaccounts/token`, `pods/exec` from unusual principals, and RBAC changes outside the GitOps pipeline.

Scope and authorization. Test only clusters and namespaces covered by the engagement scope; escalation proofs should use throwaway resources you create and delete. Node-level testing requires explicit authorization since it can destabilize workloads.