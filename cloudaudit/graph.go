package cloudaudit

import (
	"fmt"
	"sort"
	"strings"
)

// Node types of a privilege-escalation graph.
const (
	NodeEntity = "entity" // user / role / group / k8s subject
	NodeRule   = "rule"   // escalation primitive that matched
	NodeTarget = "target" // privilege reached: admin or elevated
)

// Target node ids. Critical rules reach admin, the rest reach elevated.
const (
	TargetAdmin    = "target:admin"
	TargetElevated = "target:elevated"
)

// Node of the graph.
type Node struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// Edge of the graph.
type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
}

// Graph is a small directed graph: entity --via--> rule --grants--> target.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
	index map[string]bool
	edges map[string]bool
}

func newGraph() *Graph { return &Graph{index: map[string]bool{}, edges: map[string]bool{}} }

func (g *Graph) addNode(id, typ, label string) {
	if g.index[id] {
		return
	}
	g.index[id] = true
	g.Nodes = append(g.Nodes, Node{ID: id, Type: typ, Label: label})
}

func (g *Graph) addEdge(from, to, label string) {
	k := from + "\x00" + to
	if g.edges[k] {
		return
	}
	g.edges[k] = true
	g.Edges = append(g.Edges, Edge{From: from, To: to, Label: label})
}

// addEscalation records entity --rule--> target for one finding.
func (g *Graph) addEscalation(entity, ruleID, severity string) {
	eid := "entity:" + entity
	rid := "rule:" + ruleID
	tid := TargetElevated
	if severity == SevCritical {
		tid = TargetAdmin
	}
	g.addNode(eid, NodeEntity, entity)
	g.addNode(rid, NodeRule, ruleID)
	if tid == TargetAdmin {
		g.addNode(tid, NodeTarget, "admin")
	} else {
		g.addNode(tid, NodeTarget, "elevated")
	}
	g.addEdge(eid, rid, "via")
	g.addEdge(rid, tid, "grants")
}

// PathsToPrivilege returns every shortest path (BFS) from each entity node to
// any target node, as lists of node labels.
func (g *Graph) PathsToPrivilege() [][]string {
	adj := map[string][]string{}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	label := map[string]string{}
	typ := map[string]string{}
	for _, n := range g.Nodes {
		label[n.ID] = n.Label
		typ[n.ID] = n.Type
	}
	var out [][]string
	for _, n := range g.Nodes {
		if n.Type != NodeEntity {
			continue
		}
		// BFS keeping every shortest path.
		type item struct {
			id   string
			path []string
		}
		dist := map[string]int{n.ID: 0}
		queue := []item{{n.ID, []string{n.ID}}}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if typ[cur.id] == NodeTarget {
				labels := make([]string, len(cur.path))
				for i, id := range cur.path {
					labels[i] = label[id]
				}
				out = append(out, labels)
				continue
			}
			for _, nx := range adj[cur.id] {
				d := len(cur.path)
				if old, ok := dist[nx]; ok && old < d {
					continue
				}
				dist[nx] = d
				p := append(append([]string{}, cur.path...), nx)
				queue = append(queue, item{nx, p})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.Join(out[i], "\x00") < strings.Join(out[j], "\x00") })
	return out
}

// DOT renders the graph for Graphviz.
func (g *Graph) DOT() string {
	var b strings.Builder
	b.WriteString("digraph privesc {\n  rankdir=LR;\n")
	for _, n := range g.Nodes {
		shape := "box"
		color := "black"
		switch n.Type {
		case NodeRule:
			shape = "ellipse"
			color = "orange"
		case NodeTarget:
			shape = "doubleoctagon"
			color = "red"
		}
		fmt.Fprintf(&b, "  %q [label=%q shape=%s color=%s];\n", n.ID, n.Label, shape, color)
	}
	for _, e := range g.Edges {
		fmt.Fprintf(&b, "  %q -> %q [label=%q];\n", e.From, e.To, e.Label)
	}
	b.WriteString("}\n")
	return b.String()
}
