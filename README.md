# Kubernetes RBAC Playbook

"RBAC review" in most pentest reports means grepping ClusterRoleBindings for `cluster-admin`, which finds the least interesting half of the problem. The interesting half is the per-workload question: which pods carry tokens with power, and what does one compromised pod inherit. My thesis: in containerized estates the unit of compromise is not the user, it is the pod, and an RBAC review that evaluates identities without workloads is reviewing half the graph. One RCE in a boring microservice converts into whatever its service account binding allows, and the binding was almost always set by a Helm chart author optimizing for a smooth demo, not by your security team.

## Where the defaults hurt you

Out of the box, every pod gets its service account token mounted automatically, the default service account in each namespace has no special rights, and nobody audits which workloads deviate. So the first pass is a mapping: for every workload spec, check `automountServiceAccountToken` and record which mounted service account maps to which RoleBindings. The repeat offenders are vendor Helm charts and operator deployments -- monitoring agents, CI runners, backup controllers shipped with a `ClusterRole` granting `get/list/watch` on `secrets` cluster-wide because the chart needed one convenient path in its own namespace. I have lost count of how many clusters I have walked into through exactly this door: compromise the monitoring agent's endpoint, read its token, read every secret in the cluster. The second-order meaning is that third-party manifests are identity grants, and organizations review the software but not the permissions it arrives with. Treat a chart's RBAC block as part of the attack surface, reviewed like code.

## Ground truth is `kubectl auth can-i`, not the manifests

From any pod context you hold, `kubectl auth can-i --list` is what the API server actually believes, which frequently differs from what the YAML in git says -- admission controllers, aggregation, and drift see to that. Run it for namespace scope and cluster scope. Then enumerate outward: every RoleBinding and ClusterRoleBinding resolved to subjects, flagged for `system:` group bindings (especially `system:masters` and anything generous to `system:authenticated` or `system:unauthenticated`), wildcard verbs or resources, and any grant touching the escalation verbs. The manifest-vs-live divergence is itself a finding: a cluster where git says one thing and the API says another has no reviewable state at all.

## The escalation set, in order

Four primitives decide whether a foothold is an incident or a footnote, and I test them in this order. Create pods: `create` on `pods` in any namespace lets me run a privileged pod or one with a `hostPath` mount to the node filesystem, which is node access wearing a container costume. `pods/exec`: the ability to execute into an existing privileged or better-connected pod inherits that pod's power without creating anything. TokenRequest and `serviceaccounts/token`: the ability to mint tokens for a service account with stronger bindings is identity laundering -- I become a better identity through a worse one. Secrets read: `get secrets` in namespaces holding operator or controller credentials inherits whatever those operators control. Each test gets a minimal proof -- one canary pod, one token minted for a low-value SA -- never a spray. The second-order meaning across all four: authorization in Kubernetes composes transitively, so the reviewer must walk identity chains, not individual bindings.

## Admission control is where enforcement should live

RBAC answers "who may ask"; admission answers "what they may create", and most clusters run neither meaningfully. Pod Security Admission enforcing `restricted` or at least `baseline` at namespace level kills most of the create-pod-to-node chain before it starts. The classic gap: RBAC grants look reasonable while every workload in the namespace runs privileged with hostPath, because nothing ever evaluated what the RBAC-granted creation rights could actually produce. Check whether admission policies exist, what they exempt, and who can change them -- a policy editable by the same identity it constrains is a suggestion, not a control. Second-order point: in Kubernetes, prevention is cheaper than detection, and admission is the only layer that prevents. Detecting a hostile pod after it reads the node's `/var/lib/kubelet` is forensics, not security.

## The API server's edges nobody reviews

Anonymous requests to the kubelet read-only port, the unauthenticated health endpoints that leak pod metadata, and -- the modern classic -- RBAC misconfigurations that allow `get` on `nodes/proxy`, which is kubelet API access through the API server with API server privileges. The Kubernetes API server itself trusts its own proxying, so grants that look like read-only monitoring turn out to be arbitrary request forwarding to every kubelet in the cluster. I check these edges precisely because they sit outside the RBAC-for-humans mental model. Also on the list: etcd credentials wherever they appear in manifests, and service account token projection settings on workloads that do not need tokens at all -- the strongest finding is the token that does not exist.

## Drift is the enemy of every finding above

Clusters change weekly, and the RBAC that was tight at deployment is loosened incrementally by debugging. A review is a photograph; the recommendation that matters is the mechanism -- GitOps-managed RBAC with admission enforcement on drift -- that turns the photograph back into a control. Absent that, my findings regenerate within two quarters, and I tell clients that explicitly.

## Closing

Kubernetes security posture is decided at the moment a pod is created and at the moment a chart is installed -- not in the dashboard where the bindings are displayed. Review what workloads inherit, not just what users are granted.

-- In Kubernetes, every vendor chart is an identity grant, and nobody has ever read the RBAC block before clicking install.
