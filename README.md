# Kubernetes RBAC playbook: the pod is the identity, review what it inherits

"RBAC review" in most pentest reports means grepping ClusterRoleBindings for `cluster-admin`, which finds the least interesting half of the problem. The interesting half is the per-workload question: which pods carry tokens with power, and what does one compromised pod inherit. My thesis: in containerized estates the unit of compromise is not the user, it is the pod, and an RBAC review that evaluates identities without workloads is reviewing half the graph. One RCE in a boring microservice converts into whatever its service account binding allows, and the binding was almost always set by a Helm chart author optimizing for a smooth demo, not by your security team.

## Where the defaults hurt you

Out of the box, every pod gets its service account token mounted automatically, the default service account in each namespace has no special rights, and nobody audits which workloads deviate. So the first pass is a mapping: for every workload spec, check `automountServiceAccountToken` and record which mounted service account maps to which RoleBindings. The repeat offenders are vendor Helm charts and operator deployments -- monitoring agents, CI runners, backup controllers shipped with a `ClusterRole` granting `get/list/watch` on `secrets` cluster-wide because the chart needed one convenient path in its own namespace. I have lost count of how many clusters I have walked into through exactly this door: compromise the monitoring agent's endpoint, read `/var/run/secrets/kubernetes.io/serviceaccount/token`, read every secret in the cluster. Third-party manifests are identity grants, and organizations review the software but not the permissions it arrives with. Treat a chart's RBAC block as part of the attack surface, reviewed like code. In practice that means every chart's RBAC objects go into the review queue before the chart is allowed into a namespace that matters.

## Ground truth is `kubectl auth can-i`, not the manifests

From any pod context you hold, `kubectl auth can-i --list` is what the API server actually believes, which frequently differs from what the YAML in git says -- admission controllers, aggregated ClusterRoles, and drift see to that. Run it for namespace scope and cluster scope, then enumerate outward:

```
    kubectl auth can-i --list                        # what THIS token can do
    kubectl auth can-i create pods -n default        # the first escalation test
    kubectl auth can-i create pods/exec -n kube-system
    kubectl auth can-i create token --as=system:serviceaccount:kube-system:coredns
    kubectl get clusterrolebindings -o json | \
      jq -r '.items[] | .metadata.name as $b | .subjects[]? |
             "\($b)  \(.kind)/\(.name)  ->  \(.apiGroup)"' | sort -u
```

Flag `system:` group bindings (especially `system:masters` and anything generous to `system:authenticated` or `system:unauthenticated`), wildcard verbs or resources (`apiGroups: ["*"]`), and every grant touching the escalation verbs below. The manifest-versus-live divergence is itself a finding: a cluster where git says one thing and the API says another has no reviewable state at all.

## The escalation set, in order

Four primitives decide whether a foothold is an incident or a footnote, and I test them in this order. Create pods: `create` on `pods` in any namespace lets me run a privileged pod or one with a `hostPath` mount to the node filesystem, which is node access wearing a container costume. `pods/exec`: the ability to execute into an existing privileged or better-connected pod inherits that pod's power without creating anything. TokenRequest and `serviceaccounts/token`: the ability to mint tokens for a service account with stronger bindings is identity laundering -- I become a better identity through a worse one; note that projected TokenRequest tokens carry their own `exp` and audience, which matters for both exploitation and detection. Secrets read: `get secrets` in namespaces holding operator or controller credentials inherits whatever those operators control. Each test gets a minimal proof -- one canary pod, one token minted for a low-value service account -- never a spray. The binding-to-subject listing that anchors the whole review:

```
    kubectl get clusterrolebindings -o \
      jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.roleRef.name}{"\t"}{.subjects[*].name}{"\n"}{end}'
```

The pattern across all four: authorization in Kubernetes composes transitively, so the reviewer must walk identity chains, not individual bindings.

## Admission control is where enforcement should live

RBAC answers "who may ask"; admission answers "what they may create", and most clusters run neither meaningfully. Pod Security Admission enforcing `restricted` or at least `baseline` at namespace level kills most of the create-pod-to-node chain before it starts; the labels are `pod-security.kubernetes.io/enforce: restricted` with `enforce-version` alongside. The classic gap: RBAC grants look reasonable while every workload in the namespace runs privileged with hostPath, because nothing ever evaluated what the RBAC-granted creation rights could actually produce. Check whether admission policies exist, what they exempt, and who can change them -- a ValidatingAdmissionPolicy (or a webhook) editable by the same identity it constrains is a suggestion, not a control. In Kubernetes, prevention is cheaper than detection, and admission is the only layer that prevents. Detecting a hostile pod after it reads the node's `/var/lib/kubelet` is forensics, not security.

## The API server's edges nobody reviews

Anonymous requests to the kubelet read-only port (10255, deprecated but still breathing), the health endpoints that leak pod metadata, and -- the modern classic -- RBAC grants allowing `get` or `create` on `nodes/proxy`, which is kubelet API access through the API server with API-server privileges. The API server trusts its own proxying, so grants that look like read-only monitoring turn out to be arbitrary request forwarding to every kubelet in the cluster, including the `/run` and `/exec` subresources that execute commands. I check these edges precisely because they sit outside the RBAC-for-humans mental model. Also on the list: etcd credentials wherever they appear in manifests, and token projection settings on workloads that do not need tokens at all -- the strongest finding is the token that does not exist.

## Drift is the enemy of every finding above

Clusters change weekly, and the RBAC that was tight at deployment is loosened incrementally by debugging. A review is a photograph; the recommendation that matters is the mechanism -- GitOps-managed RBAC with admission enforcement on drift -- that turns the photograph back into a control. Absent that, my findings regenerate within two quarters, and I tell clients that explicitly.

## Defender telemetry: what the API server saw

Kubernetes writes its authorization decisions down, which makes this one of the more detectable attack classes -- if the audit policy actually logs requestObject and verb at Metadata or RequestEntity level. The signals:

| Signal | Audit log field / event | Meaning | Noise |
|---|---|---|---|
| `create pods` from a principal with no pod history | `verb=create`, `objectRef.resource=pods` | escalation primitive probe | low |
| `create .../token` for a stronger SA | `objectRef.subresource=token` | identity laundering | near zero |
| `pods/exec` into system/components pods | `subresource=exec`, `code=200` | lateral movement via exec | medium |
| `get/list secrets` at cluster scope by app SA | `objectRef.resource=secrets`, `namespace!=app-ns` | chart-grade secret harvesting | medium |
| `nodes/proxy` access from non-node principals | `objectRef.resource=nodes/proxy` | kubelet takeover via API | very low |
| Binding created outside GitOps window | `create clusterrolebindings` | standing escalation added | low |

One engagement captures the review half: every human binding in the cluster was textbook, and the CI runner's service account -- chart-installed, chart-scoped -- could create pods in any namespace and mint tokens cluster-wide. Nobody had ever listed the runner's permissions because it "only ran builds". The developers' `cluster-admin` usage was the thing everyone watched; the runner was the thing everyone used. RBAC reviews aimed at users find users' problems, and the outage started from the pod nobody considered an identity.

## What I would attach my name to

Kubernetes security posture is decided at the moment a pod is created and at the moment a chart is installed -- not in the dashboard where the bindings are displayed. Review what workloads inherit, not just what users are granted.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
