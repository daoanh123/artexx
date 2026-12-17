package cloudaudit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// k8sRule maps a resource + verbs to an escalation path. A rule matches when
// the RBAC rule grants the resource (or "*") with any listed verb (or "*").
type k8sRule struct {
	Path     string
	Resource string
	Verbs    []string
	Title    string
}

// Base severity per path (cain-agent SEVERITY_BY_PATH plus escalate/bind/impersonate).
var k8sSeverity = map[string]string{
	"wildcard_permission":   SevCritical,
	"rbac_manage":           SevCritical,
	"rbac_escalate":         SevCritical,
	"impersonate":           SevCritical,
	"nodes_proxy":           SevCritical,
	"create_pods":           SevHigh,
	"workload_create":       SevHigh,
	"pods_exec":             SevHigh,
	"secrets_access":        SevHigh,
	"service_account_token": SevHigh,
	"daemonset_deploy":      SevHigh,
	"csr_approve":           SevHigh,
	"pods_portforward":      SevMedium,
}

var k8sRules = []k8sRule{
	{"wildcard_permission", "*", []string{"*"}, "Wildcard permission on all resources"},
	{"rbac_manage", "roles", []string{"create", "update", "patch"}, "Can create or modify Roles (RBAC takeover)"},
	{"rbac_manage", "clusterroles", []string{"create", "update", "patch"}, "Can create or modify ClusterRoles (RBAC takeover)"},
	{"rbac_manage", "rolebindings", []string{"create", "update", "patch"}, "Can create or modify RoleBindings (privilege assignment)"},
	{"rbac_manage", "clusterrolebindings", []string{"create", "update", "patch"}, "Can create or modify ClusterRoleBindings (cluster admin)"},
	{"rbac_escalate", "roles", []string{"escalate", "bind"}, "Has escalate/bind on Roles (grant permissions it does not hold)"},
	{"rbac_escalate", "clusterroles", []string{"escalate", "bind"}, "Has escalate/bind on ClusterRoles (grant permissions it does not hold)"},
	{"impersonate", "users", []string{"impersonate"}, "Can impersonate users"},
	{"impersonate", "groups", []string{"impersonate"}, "Can impersonate groups (e.g. system:masters)"},
	{"impersonate", "serviceaccounts", []string{"impersonate"}, "Can impersonate service accounts"},
	{"create_pods", "pods", []string{"create"}, "Can create pods (hostPath / hostNetwork / privileged escape, mount any SA)"},
	{"workload_create", "deployments", []string{"create", "update", "patch"}, "Can create or change Deployments (run pods with any SA)"},
	{"workload_create", "jobs", []string{"create"}, "Can create Jobs (run pods with any SA)"},
	{"workload_create", "cronjobs", []string{"create", "update", "patch"}, "Can create CronJobs (run pods with any SA)"},
	{"workload_create", "statefulsets", []string{"create", "update", "patch"}, "Can create StatefulSets (run pods with any SA)"},
	{"pods_exec", "pods/exec", []string{"create", "get"}, "Can exec into pods (command execution in cluster)"},
	{"pods_exec", "pods/attach", []string{"create", "get"}, "Can attach to pods"},
	{"pods_portforward", "pods/portforward", []string{"create", "get"}, "Can port-forward to pods (network access to cluster services)"},
	{"secrets_access", "secrets", []string{"get", "list", "watch"}, "Can read secrets (includes service account tokens)"},
	{"service_account_token", "serviceaccounts/token", []string{"create"}, "Can mint service account tokens (token theft)"},
	{"nodes_proxy", "nodes/proxy", []string{"*", "get", "create"}, "Can reach the kubelet API via nodes/proxy (node takeover)"},
	{"daemonset_deploy", "daemonsets", []string{"create", "update", "patch"}, "Can create DaemonSets (code execution on every node)"},
	{"csr_approve", "certificatesigningrequests/approval", []string{"update", "patch"}, "Can approve CSRs (mint client certificates)"},
}

type rbacRule struct {
	APIGroups []string `yaml:"apiGroups"`
	Resources []string `yaml:"resources"`
	Verbs     []string `yaml:"verbs"`
}

type rbacObj struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	Rules   []rbacRule `yaml:"rules"`
	RoleRef struct {
		Kind string `yaml:"kind"`
		Name string `yaml:"name"`
	} `yaml:"roleRef"`
	Subjects []struct {
		Kind      string `yaml:"kind"`
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"subjects"`
	Items []rbacObj `yaml:"items"`
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (r k8sRule) hit(rr rbacRule) bool {
	resOK := has(rr.Resources, "*") || has(rr.Resources, r.Resource)
	if r.Resource == "*" {
		resOK = has(rr.Resources, "*")
	}
	if !resOK {
		return false
	}
	if has(rr.Verbs, "*") {
		return true
	}
	for _, v := range r.Verbs {
		if v != "*" && has(rr.Verbs, v) {
			return true
		}
	}
	return false
}

// rolePaths returns the escalation paths of a Role/ClusterRole and the
// matching rule titles.
func rolePaths(rules []rbacRule) (paths []string, titles []string) {
	for _, rr := range rules {
		for _, kr := range k8sRules {
			if kr.hit(rr) {
				paths = append(paths, kr.Path)
				titles = append(titles, kr.Title)
			}
		}
	}
	return uniqSorted(paths), uniqSorted(titles)
}

func pathsSeverity(paths []string) string {
	sev := SevInfo
	for _, p := range paths {
		sev = maxSeverity(sev, k8sSeverity[p])
	}
	return sev
}

// Built-in roles that every cluster has; they are only reported when bound to
// a non-system subject.
func builtinRole(name string) bool {
	return strings.HasPrefix(name, "system:") || name == "cluster-admin" || name == "admin" || name == "edit" || name == "view"
}

func systemSubject(kind, name, ns string) bool {
	if strings.HasPrefix(name, "system:") && name != "system:anonymous" && name != "system:unauthenticated" && name != "system:authenticated" {
		return true
	}
	return kind == "ServiceAccount" && (ns == "kube-system" || ns == "kube-public")
}

// AnalyzeK8sRBAC reads `kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o json`
// (or YAML, multi-document allowed) and reports dangerous roles and who holds them.
func AnalyzeK8sRBAC(content []byte) (*Result, error) {
	var objs []rbacObj
	dec := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var o rbacObj
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("cannot parse RBAC input: %w", err)
		}
		if len(o.Items) > 0 {
			objs = append(objs, o.Items...)
		} else if o.Kind != "" {
			objs = append(objs, o)
		}
	}
	if len(objs) == 0 {
		return nil, errors.New("no Role, ClusterRole, RoleBinding or ClusterRoleBinding objects found")
	}
	type roleInfo struct {
		paths, titles []string
	}
	roles := map[string]roleInfo{} // "Kind/ns/name"
	key := func(kind, ns, name string) string {
		if kind == "ClusterRole" {
			ns = ""
		}
		return kind + "/" + ns + "/" + name
	}
	res := &Result{Kind: KindK8s, Provider: "kubernetes", Graph: newGraph()}
	for _, o := range objs {
		if o.Kind != "Role" && o.Kind != "ClusterRole" {
			continue
		}
		p, t := rolePaths(o.Rules)
		roles[key(o.Kind, o.Metadata.Namespace, o.Metadata.Name)] = roleInfo{p, t}
		if len(p) == 0 || builtinRole(o.Metadata.Name) {
			continue
		}
		res.Findings = append(res.Findings, Finding{
			RuleID: "k8s:role:" + strings.Join(p, "+"), Severity: pathsSeverity(p),
			Resource: resName(o.Kind, o.Metadata.Namespace, o.Metadata.Name),
			Title:    "Role grants privilege-escalation primitives",
			Detail:   strings.Join(t, "; "),
			Evidence: map[string]any{"paths": p},
		})
	}
	// Well-known built-ins when their definitions were not exported.
	if _, ok := roles[key("ClusterRole", "", "cluster-admin")]; !ok {
		roles[key("ClusterRole", "", "cluster-admin")] = roleInfo{[]string{"wildcard_permission"}, []string{"Wildcard permission on all resources"}}
	}
	for _, o := range objs {
		if o.Kind != "RoleBinding" && o.Kind != "ClusterRoleBinding" {
			continue
		}
		ri, ok := roles[key(o.RoleRef.Kind, o.Metadata.Namespace, o.RoleRef.Name)]
		if !ok || len(ri.paths) == 0 {
			continue
		}
		for _, s := range o.Subjects {
			if systemSubject(s.Kind, s.Name, s.Namespace) {
				continue
			}
			subj := s.Kind + ":" + s.Name
			if s.Kind == "ServiceAccount" {
				subj = "ServiceAccount:" + s.Namespace + "/" + s.Name
			}
			sev := pathsSeverity(ri.paths)
			title := "Subject is bound to a role with privilege-escalation primitives"
			rule := "k8s:binding"
			if s.Name == "system:anonymous" || s.Name == "system:unauthenticated" {
				sev = SevCritical
				title = "Anonymous / unauthenticated users are bound to a privileged role"
				rule = "k8s:anonymous-binding"
			}
			scope := "namespace " + o.Metadata.Namespace
			if o.Kind == "ClusterRoleBinding" {
				scope = "cluster-wide"
			}
			res.Findings = append(res.Findings, Finding{
				RuleID: rule, Severity: sev, Resource: subj, Title: title,
				Detail:   fmt.Sprintf("%s %s → %s %s (%s): %s", o.Kind, o.Metadata.Name, o.RoleRef.Kind, o.RoleRef.Name, scope, strings.Join(ri.titles, "; ")),
				Evidence: map[string]any{"binding": resName(o.Kind, o.Metadata.Namespace, o.Metadata.Name), "role": o.RoleRef.Name, "paths": ri.paths},
			})
			for _, p := range ri.paths {
				res.Graph.addEscalation(subj, "k8s:"+p, k8sSeverity[p])
			}
		}
	}
	sort.SliceStable(res.Graph.Nodes, func(i, j int) bool { return res.Graph.Nodes[i].ID < res.Graph.Nodes[j].ID })
	res.finish()
	return res, nil
}

func resName(kind, ns, name string) string {
	if ns == "" || kind == "ClusterRole" || kind == "ClusterRoleBinding" {
		return kind + "/" + name
	}
	return kind + "/" + ns + "/" + name
}
