package admin

import (
	"github.com/bjdgyc/anylink/dbdata"
	"github.com/bjdgyc/anylink/sessdata"
	"net/http"
)

// A preview is read-only. Existing API clients still save in one request.
func commitChange(w http.ResponseWriter, r *http.Request, change dbdata.PolicyChange, save func() error) bool {
	preview := r.URL.Query().Get("impact") == "1"
	users, sessions, err := sessdata.ApplyPolicyChange(change, preview, save)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return false
	}
	if preview {
		RespSucess(w, map[string]int{"users": users, "sessions": sessions})
		return false
	}
	return true
}
