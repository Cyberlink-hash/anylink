package sessdata

import (
	"github.com/bjdgyc/anylink/dbdata"
	"testing"
)

func TestPolicyEviction(t *testing.T) {
	preData(t.TempDir())
	defer func() {
		done := make(chan struct{})
		dbdata.UserActLogIns.Pool.JobQueue <- func() { close(done) }
		<-done
		_ = dbdata.Stop()
	}()
	user := dbdata.User{Username: "policy-evict", Status: 1, Groups: []string{"group1", "other"}}
	if err := dbdata.Add(&user); err != nil {
		t.Fatal(err)
	}
	var g dbdata.Group
	if err := dbdata.One("Name", "group1", &g); err != nil {
		t.Fatal(err)
	}
	active := NewSession("")
	active.Username, active.Group = user.Username, g.Name
	if active.NewConn() == nil {
		t.Fatal("test connection")
	}
	sleeping := NewSession("")
	sleeping.Username, sleeping.Group = user.Username, g.Name
	other := NewSession("")
	other.Username, other.Group = user.Username, "other"
	defer CloseSess(other.Token)
	draft := user
	draft.Groups = []string{"other"}

	change := dbdata.PolicyChange{User: &draft}
	save := func() error { return dbdata.Set(&draft) }
	n, count, err := ApplyPolicyChange(change, true, save)
	if err != nil || n != 1 || count != 2 || Token2Sess(active.Token) == nil {
		t.Fatalf("preview %d %d %v", n, count, err)
	}
	if _, _, err := ApplyPolicyChange(change, false, func() error { return dbdata.ErrNotFound }); err == nil || Token2Sess(sleeping.Token) == nil {
		t.Fatal("failed write evicted sessions")
	}
	if _, _, err := ApplyPolicyChange(change, false, save); err != nil {
		t.Fatal(err)
	}
	if Token2Sess(active.Token) != nil || Token2Sess(sleeping.Token) != nil || Token2Sess(other.Token) == nil {
		t.Fatal("incorrect policy eviction")
	}
}
