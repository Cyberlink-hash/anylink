package dbdata

import (
	"maps"
	"reflect"
	"slices"
	"strings"
)

// PolicyChange describes one admin operation. Preview and commit share the same
// normalization and selection rules as tunnel setup.
type PolicyChange struct {
	Group   *Group
	Policy  *Policy
	Network *NetworkPolicy
	User    *User
	Delete  bool
}

type SessionTarget struct {
	Username, Group, Remote string
}

type policyView struct {
	LAN, Split, Boundary, DefaultDeny bool
	Bandwidth                         int
	DNS, Domains, Include, Exclude    []string
	DynamicInclude, DynamicExclude    string
	Rules                             []GroupLinkAcl
}

func routeValues(entries []ValData) []string {
	values := make([]string, 0, len(entries))
	for _, e := range entries {
		values = append(values, e.Val)
	}
	return values
}

// Compare the ordered rules that actually match this login, including the
// route/fragment boundary even when all direct policies skip this user.
func effectiveView(g Group, p *Policy, policies map[int]*NetworkPolicy, target SessionTarget, member bool) policyView {
	ApplyUserPolicy(&g, p)
	view := policyView{LAN: g.AllowLan, Split: g.NoGlobalDns, Bandwidth: g.Bandwidth,
		DNS: routeValues(g.ClientDns), Domains: routeValues(g.SplitDns),
		Include: routeValues(g.RouteInclude), Exclude: routeValues(g.RouteExclude),
		DynamicInclude: g.DsIncludeDomains, DynamicExclude: g.DsExcludeDomains,
		Boundary: len(g.NetworkPolicyIDs) > 0, DefaultDeny: len(g.LinkAcl) > 0}
	add := func(rule GroupLinkAcl) {
		rule.Note = ""
		rule.NetworkPolicyId = 0
		rule.Port = "" // compare normalized Ports
		view.Rules = append(view.Rules, rule)
	}
	for _, id := range g.NetworkPolicyIDs {
		n := policies[id]
		if n != nil && n.Matches(target.Username, target.Remote, member) {
			for _, rule := range n.Rules {
				add(rule)
			}
		}
	}
	for _, rule := range g.LinkAcl {
		if rule.NetworkPolicyId != 0 {
			view.Boundary = true
			n := policies[rule.NetworkPolicyId]
			if n == nil || !n.Matches(target.Username, target.Remote, member) {
				continue
			}
		}
		add(rule)
	}
	return view
}

func (change PolicyChange) Affected(targets []SessionTarget) (map[SessionTarget]bool, error) {
	affected := make(map[SessionTarget]bool)
	if len(targets) == 0 {
		return affected, nil
	}
	var err error
	switch {
	case change.User != nil:
		u := change.User
		if u.Id == 0 {
			return affected, nil
		}
		var old User
		if err = One("Id", u.Id, &old); err != nil {
			return nil, err
		}
		for _, t := range targets {
			removed := slices.Contains(old.Groups, t.Group) && !slices.Contains(u.Groups, t.Group)
			if t.Username == old.Username && (change.Delete || normalizeUsername(u.Username) != old.Username || u.Status != 1 || removed) {
				affected[t] = true
			}
		}
		return affected, nil
	case change.Group != nil:
		if change.Group.Id == 0 {
			return affected, nil
		}
		if !change.Delete {
			err = prepareGroup(change.Group)
		}
	case change.Policy != nil:
		if change.Delete {
			draft := Policy{}
			err = One("Id", change.Policy.Id, &draft)
			draft.Status = 0
			change.Policy = &draft
		} else {
			err = preparePolicy(change.Policy)
		}
	case change.Network != nil:
		err = prepareNetworkPolicy(change.Network)
	}
	if err != nil {
		return nil, err
	}

	// Batch user data: the admission lock is also used by tunnel setup.
	names := map[string]bool{}
	for _, t := range targets {
		name := normalizeUsername(t.Username)
		if change.Policy == nil || normalizeUsername(change.Policy.Username) == name {
			names[name] = true
		}
	}
	policies := map[string][]Policy{}
	memberships := map[string][]string{}
	usernames := make([]string, 0, len(names))
	for name := range names {
		usernames = append(usernames, name)
	}
	for start := 0; start < len(usernames); start += 500 {
		batch := usernames[start:min(start+500, len(usernames))]
		var rows []Policy
		args := make([]any, len(batch))
		for i, name := range batch {
			args[i] = name
		}
		placeholders := strings.Repeat("?,", len(batch)-1) + "?"
		if err := xdb.Where("status = 1 AND LOWER(username) IN ("+placeholders+")", args...).Find(&rows); err != nil {
			return nil, err
		}
		for _, row := range rows {
			name := normalizeUsername(row.Username)
			policies[name] = append(policies[name], row)
		}
		if change.Policy == nil {
			var users []User
			if err := xdb.Cols("username", "groups").In("username", batch).Find(&users); err != nil {
				return nil, err
			}
			for _, u := range users {
				memberships[u.Username] = u.Groups
			}
		}
	}
	groups := map[string]Group{}
	networks := map[int]*NetworkPolicy{}
	for _, t := range targets {
		if change.Policy != nil && normalizeUsername(change.Policy.Username) != normalizeUsername(t.Username) {
			continue
		}
		g, ok := groups[t.Group]
		if !ok {
			if err := One("Name", t.Group, &g); err != nil {
				if CheckErrNotFound(err) {
					continue
				}
				return nil, err
			}
			groups[t.Group] = g
		}
		next := g
		if change.Group != nil {
			if g.Id != change.Group.Id {
				continue
			}
			next = *change.Group
			if change.Delete || next.Name != g.Name || next.Status != g.Status {
				affected[t] = true
				continue
			}
		}
		if n := change.Network; n != nil && n.GroupIds != nil {
			next.NetworkPolicyIDs = updatedPolicyIDs(g.NetworkPolicyIDs, n.Id, slices.Contains(*n.GroupIds, g.Id))
		}
		ids := append(slices.Clone(g.NetworkPolicyIDs), next.NetworkPolicyIDs...)
		for _, acl := range [][]GroupLinkAcl{g.LinkAcl, next.LinkAcl} {
			for _, rule := range acl {
				if rule.NetworkPolicyId != 0 {
					ids = append(ids, rule.NetworkPolicyId)
				}
			}
		}
		if change.Network != nil && !slices.Contains(ids, change.Network.Id) {
			continue
		}
		rows := policies[normalizeUsername(t.Username)]
		current, err := selectPolicy(rows, g.Id, nil)
		if err != nil {
			return nil, err
		}
		selected := current
		if change.Policy != nil {
			selected, err = selectPolicy(rows, g.Id, change.Policy)
			if err != nil {
				return nil, err
			}
		}
		// User connection policies do not change rule selection.
		if change.Policy != nil {
			affected[t] = !reflect.DeepEqual(effectiveView(g, current, nil, t, false), effectiveView(next, selected, nil, t, false))
			continue
		}
		member := slices.Contains(memberships[normalizeUsername(t.Username)], t.Group)
		for _, id := range ids {
			// A new direct association has no ID until commit.
			if id == 0 {
				continue
			}
			if networks[id] == nil {
				n := new(NetworkPolicy)
				if err := One("Id", id, n); err != nil {
					return nil, err
				}
				if err := ValidateNetworkRules(n.Rules); err != nil {
					return nil, err
				}
				networks[id] = n
			}
		}
		before := effectiveView(g, current, networks, t, member)
		draft := networks
		if n := change.Network; n != nil {
			draft = maps.Clone(networks)
			draft[n.Id] = n
		}
		affected[t] = !reflect.DeepEqual(before, effectiveView(next, selected, draft, t, member))
	}
	return affected, nil
}
