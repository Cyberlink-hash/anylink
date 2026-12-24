package dbdata

import "testing"

func TestSessionImpact(t *testing.T) {
	u, a, b := policyScopeFixture(t)
	home := SessionTarget{u.Username, a.Name, "192.0.2.1:1000"}
	away := SessionTarget{u.Username, a.Name, "203.0.113.1:2000"}
	ops := SessionTarget{u.Username, b.Name, home.Remote}
	check := func(c PolicyChange, homeWant, awayWant, opsWant bool) {
		t.Helper()
		result, err := c.Affected([]SessionTarget{home, away, ops})
		if err != nil || result[home] != homeWant || result[away] != awayWant || result[ops] != opsWant {
			t.Fatalf("impact %+v %v", result, err)
		}
	}
	p := inheritedPolicy(u, a.Id)
	p.DnsMode = "custom"
	p.ClientDns = []ValData{{Val: "10.0.1.53"}}
	check(PolicyChange{Policy: &p}, true, true, false)
	if err := SetPolicy(&p); err != nil {
		t.Fatal(err)
	}
	check(PolicyChange{Policy: &Policy{Id: p.Id}, Delete: true}, true, true, false)
	a.ClientDns = []ValData{{Val: "10.0.1.51"}}
	check(PolicyChange{Group: &a}, false, false, false)
	n := associationPolicy("dynamic")
	n.Usernames = nil
	n.UserMode = NetworkPolicyGroupMembers
	n.GroupIds = policyGroupIDs(a.Id)
	n.SourceIPs = []string{"192.0.2.0/24"}
	if err := SetNetworkPolicy(&n); err != nil {
		t.Fatal(err)
	}
	n.Rules[0].Note = "note only"
	check(PolicyChange{Network: &n}, false, false, false)
	n.ExcludedUsernames = []string{u.Username}
	check(PolicyChange{Network: &n}, true, false, false)
	u.Groups = []string{b.Name}
	check(PolicyChange{User: &u}, true, true, false)
}
