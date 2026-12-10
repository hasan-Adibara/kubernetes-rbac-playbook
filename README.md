# Kubernetes RBAC playbook: the pod is the identity, review what it inherits

"RBAC review" in most pentest reports means grepping ClusterRoleBindings for `cluster-admin`, which finds the least interesting half of the problem. The interesting half is the per-workload question: which pods carry tokens with power, and what does one compromised pod inherit. My thesis: in containerized estates the unit of compromise is not the user, it is the pod, and an RBAC review that evaluates identities without workloads is reviewing half the graph. One RCE in a boring microservice converts into whatever its service account binding allows, and the binding was almost always set by a Helm chart author optimizing for a smooth demo, not by your security team.

I organize the review around what I call inheritance depth: for each workload, the number of transitions between "the pod that got popped" and "the capability that ends the engagement." A pod running as default SA with no bindings has depth zero and is a footnote. A pod whose token can create pods gets depth one. A pod that can mint a token for the CI runner's SA, which can create pods anywhere, is depth two -- and depth two is where most clusters I test actually sit. The number matters because defenders count bindings while attackers count transitions, and a cluster can look clean per-binding and still be two moves from node access.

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

## The operator's decision path

Fork one: audit from bindings or from workloads. The tempting option is bindings-first, because `kubectl get clusterrolebindings` is one command and produces a tidy table. Wrong turn -- bindings describe identities nobody currently occupies. Workload-first answers the question that matters after a compromise: an RCE in namespace X inherits what? I map every `automountServiceAccountToken` to its SA's bindings and start testing from the pods most exposed to the internet. The binding table is the verification artifact, not the starting point.

Fork two, on confirming `create pods`: demonstrate with a privileged pod or a harmless one. The tempting option is the privileged hostPath pod, because it is the headline proof. It is also the wrong default: creating a privileged pod in a client cluster is a live node-exposure artifact, the pod image must come from somewhere, and an audit log entry showing `privileged: true` from a pentest principal has triggered more incident-response scrambles than any other single action I know. The right sequence: create a minimal pod with the *same RBAC that would have allowed the privileged one* (proves the primitive), capture the audit line, and state the node-access consequence analytically. Escalate to the real thing only when the client explicitly asked to watch the chain end to end.

Fork three: mint a TokenRequest or abuse a legacy token. Where `create token` exists, minting for a low-value SA is the quiet proof -- a projected token with a bounded `exp` expires on its own and leaves one audit event. The tempting alternative, grabbing a long-lived legacy token from a secret, is the wrong turn in 2026: those secrets are watched more closely now, and using one revives a credential the cluster may have already half-retired.

## The arithmetic of tokens and tables

Token mechanics have concrete numbers worth knowing. A default projected service account token historically lived for the pod's lifetime; TokenRequest tokens default to 1 hour (3600 seconds) with `--ttl` capped per `--service-account-max-token-ttl` (commonly 24 h) -- meaning a minted token is a self-expiring artifact, and detection windows matter more than token revocation. JWT size: a typical projected token is 800-1200 bytes, so token exfiltration is trivially small traffic -- a 1 KB outbound request, invisible in any volume baseline. Enumerating RBAC at scale: a 200-namespace cluster with 30 bindings per namespace yields ~6,000 binding rows, which one `jsonpath` query returns in seconds -- the entire permission surface of the cluster for the cost of a single API call, which is why "nobody had reviewed it" is never an effort excuse. And the secrets-read consequence: a namespace with 40 secrets averaging 2 KB is an 80 KB harvest for a cluster-wide `get secrets` grant -- the entire estate's credential set in one paginated list call.

## Admission control is where enforcement should live

RBAC answers "who may ask"; admission answers "what they may create", and most clusters run neither meaningfully. Pod Security Admission enforcing `restricted` or at least `baseline` at namespace level kills most of the create-pod-to-node chain before it starts; the labels are `pod-security.kubernetes.io/enforce: restricted` with `enforce-version` alongside. The classic gap: RBAC grants look reasonable while every workload in the namespace runs privileged with hostPath, because nothing ever evaluated what the RBAC-granted creation rights could actually produce. Check whether admission policies exist, what they exempt, and who can change them -- a ValidatingAdmissionPolicy (or a webhook) editable by the same identity it constrains is a suggestion, not a control. In Kubernetes, prevention is cheaper than detection, and admission is the only layer that prevents. Detecting a hostile pod after it reads the node's `/var/lib/kubelet` is forensics, not security.

## The API server's edges nobody reviews

Anonymous requests to the kubelet read-only port (10255, deprecated but still breathing), the health endpoints that leak pod metadata, and -- the modern classic -- RBAC grants allowing `get` or `create` on `nodes/proxy`, which is kubelet API access through the API server with API-server privileges. The API server trusts its own proxying, so grants that look like read-only monitoring turn out to be arbitrary request forwarding to every kubelet in the cluster, including the `/run` and `/exec` subresources that execute commands. I check these edges precisely because they sit outside the RBAC-for-humans mental model. Also on the list: etcd credentials wherever they appear in manifests, and token projection settings on workloads that do not need tokens at all -- the strongest finding is the token that does not exist.

## What each test costs in noise

Cost accounting on the API server is paid in audit events, and the denominations are well-defined. Reads (`can-i --list`, binding listings, secret name enumeration without fetching) are near-free -- they blend into controller traffic. `auth can-i` checks are SelfSubjectAccessReviews, unlogged at default audit levels, effectively silent. The expensive tier: actual pod creation, token minting, and `pods/exec` -- each is a RequestEntity-level audit event from a principal with no history of that verb, which is exactly the row in the detection table below. Loudest single action: creating a privileged pod, which is simultaneously an audit anomaly and, on nodes with runtime security agents (Falcola-style eBPF sensors), a container-level alert. The escape hatch from loudness is *smallness*: one canary pod with the RBAC proof, one token, one exec -- each demonstrated once, never repeated.

## Drift is the enemy of every finding above

Clusters change weekly, and the RBAC that was tight at deployment is loosened incrementally by debugging. A review is a photograph; the recommendation that matters is the mechanism -- GitOps-managed RBAC with admission enforcement on drift -- that turns the photograph back into a control. Absent that, my findings regenerate within two quarters, and I tell clients that explicitly.

## Failure modes of the review

The review fails in ways that look like success. `can-i --list` returning a modest set does not mean modest power: aggregated ClusterRoles and `nodes/proxy`-style subresources hide inside ordinary-looking verb lists -- the wrong recovery is grading the pod low; the right one is testing the escalation set explicitly regardless of what the list implies. Token minting that returns 403 despite a `create token` grant usually means the ResourceName restriction points elsewhere or the SA lacks `get` on itself -- wrong recovery: declaring identity laundering impossible; right recovery: reading the Role's `resourceNames` field, because the restriction is usually one name away from being irrelevant. The proof pod that stays Pending is another tell: scheduling constraints or quotas -- and a reviewer who deletes it and reports "create pods works but is impractical" has misread a resource quota as a security control. Wait for events, read `describe pod`, and separate quota friction from enforcement. And the classic: audit policy that logs only Metadata level, so the exec finding's evidence shows a request occurred but not what ran -- note the audit-policy gap in the report itself, because it is a finding about the client's visibility, not a gap in yours.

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

## The dialectic: least-privilege Kubernetes, honestly stated

The strongest version of this defense, stated as the best platform teams actually build it: every workload gets `automountServiceAccountToken: false` unless tokens are provably needed, tokens are projected TokenRequests with bounded TTL and audience, RBAC is GitOps-managed with admission enforcement on drift, Pod Security Admission enforces `restricted` per namespace, `nodes/proxy` and exec grants are denied by policy, and ValidatingAdmissionPolicies block any RoleBinding referencing escalation verbs outside a reviewed allowlist. I have tested one cluster built to that spec, and the honest result is that the pod-compromise graph bottoms out at depth zero almost everywhere -- my favorite chains were structurally unwritable. The bypass evolution that works against it attacks the supply side rather than the RBAC side: the Helm chart is still installed by a vendor, and a chart update ships new RBAC objects through the same pipeline as the code, so the permission surface mutates without ever appearing in a binding review. Second evolution: the escape verbs that RBAC cannot express -- a workload with `pods/exec` into its own namespace looks self-contained until its neighbors include a privileged daemonset, and exec is lateral movement the binding table never shows. Where the defense genuinely holds: token-based escalation from compromised pods, which tight TTLs and audience binding make a self-expiring non-event. Where it honestly loses: chart-supplied grants and adjacent-pod reach, because both live in the space between what a binding says and what a namespace contains. The honest sentence: RBAC is a graph over identities, but the attack is a graph over workloads, and only admission control polices the second graph.

## End-to-end trace: one compromised pod to cluster secrets in five hops

Follow one artifact: a monitoring agent pod, namespace `monitoring`, RCE'd at 11:17. Hop 1: the agent's token is mounted at `/var/run/secrets/kubernetes.io/serviceaccount/token` because the chart never set `automountServiceAccountToken: false`; `kubectl auth can-i --list` from inside the pod returns `create pods` cluster-wide -- a chart convenience nobody reviewed. Hop 2: `create pods` in namespace `default` where the CI runner's SA lives. Transition: primitive to placement. Hop 3: my canary pod mounts the default token but requests a TokenRequest for `sa-runner` -- one audit event, `objectRef.subresource=token`, bounded `exp` of one hour. Transition: weak identity to strong identity. Hop 4: the runner's SA holds `get secrets` at cluster scope (chart-grade grant); one paginated list call returns 80 KB of credentials, including the backup controller's object-storage key. Hop 5: the token expires on its own; the audit trail shows two creation events and one list, all from principals whose verbs had no history. Five hops, four minutes, zero privilege escalation in the RBAC sense -- every step was an allowed operation by an authorized identity, which is precisely why binding-level review missed it. Each defense maps to one hop: token mounting off kills hop 1, admission on pod creation kills hop 2, audience-bound tokens kill hop 3, namespace-scoped secret grants kill hop 4.

## Actor tiers on the inheritance graph

Script kiddie: finds a kubelet or dashboard exposed, runs the public boring-accounts check for `cluster-admin`, and stops -- their entire playbook is one binding lookup, so a cluster with clean human bindings defeats them by accident. Defenders see anonymous API probes and nothing else. Organized intrusion set: starts from a workload's token because they know chart grants are the real surface; they enumerate SelfSubjectAccessReviews silently, mint one bounded token, list secrets in a single call, and their whole presence in the audit log is three rows that look like a controller hiccup. Advanced/resourced actor: never touches the API server from the compromised pod -- they exfiltrate the mounted token file itself (1 KB of outbound traffic, invisible) and operate from infrastructure outside the cluster's telemetry entirely, where the audit log cannot follow. What each tier predicts: probes, then three-row controller-shaped audit events, then a cloud-key abuse incident whose Kubernetes origin is reconstructed weeks later. The tier-three prediction is why token-bound audience and short TTL matter more than detection: the artifact has to be worthless where the audit log ends.

## Detection engineering: token mint from the wrong workload

```yaml
title: TokenRequest for Service Account by Unrelated Workload
id: 7b2e9c41-5d8a-4f13-9e6b-8a1c3d7f5b02
status: stable
logsource:
    category: k8s_audit
detection:
    selection:
        verb: 'create'
        objectRef.subresource: 'token'
    filter_controller:
        user.username|startswith: 'system:'
    condition: selection and not filter_controller
```

Rendered against audit events at RequestEntity level. False-positive budget: legitimate controllers mint tokens -- cert-manager, vault agents, CI -- and they run as `system:` service accounts or named controllers; I budget one allowlist entry per real automation identity and zero tolerance for human-user mints, because a human minting a token is either debugging or escalating. The budget stays small because the verb is rare in healthy clusters; a rising mint count is itself the drift signal the GitOps posture is supposed to catch.

## What I would hunt next

Three surfaces the inheritance model implies and that cluster reviews rarely reach. First, chart update diffs: the RBAC objects a chart ships in version 2.4 versus 2.5 are a privilege-change event nobody reviews -- I would wire chart upgrades into the same admission review as manifest drift. Second, projected-token audiences: most workloads mint audience-wide tokens because audience configuration is undocumented effort, and an audience-bound token inventory would show exactly which compromises are self-expiring and which are portable. Third, the exec adjacency graph: for each namespace, compute which pods can exec into which -- the resulting graph is the real lateral-movement surface of the cluster, and I have never seen it drawn anywhere outside my own notes.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
