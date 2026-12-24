package sessdata

import "github.com/bjdgyc/anylink/dbdata"

// Hold DeviceAccessMu across selection, commit and eviction so a new tunnel
// cannot take a stale policy snapshot between those steps.
func ApplyPolicyChange(change dbdata.PolicyChange, preview bool, save func() error) (int, int, error) {
	DeviceAccessMu.Lock()
	defer DeviceAccessMu.Unlock()
	tokens := map[dbdata.SessionTarget][]string{}
	var targets []dbdata.SessionTarget
	sessMux.RLock()
	for token, s := range sessions {
		if s.Username == "" || s.Group == "" {
			continue
		}
		remote := s.PolicyRemoteAddr
		if remote == "" {
			remote = s.RemoteAddr
		}
		t := dbdata.SessionTarget{Username: s.Username, Group: s.Group, Remote: remote}
		if len(tokens[t]) == 0 {
			targets = append(targets, t)
		}
		tokens[t] = append(tokens[t], token)
	}
	sessMux.RUnlock()
	affected, err := change.Affected(targets)
	if err != nil {
		return 0, 0, err
	}
	users := map[string]bool{}
	var closeTokens []string
	for t, changed := range affected {
		if changed {
			users[t.Username] = true
			closeTokens = append(closeTokens, tokens[t]...)
		}
	}
	if !preview {
		if err := save(); err != nil {
			return 0, 0, err
		}
		for _, token := range closeTokens {
			CloseSess(token, dbdata.UserLogoutAdmin)
		}
	}
	return len(users), len(closeTokens), nil
}
