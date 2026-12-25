package agent

import (
	"encoding/json"
	"strings"
)

// dashRecord: what dash.bin holds once decrypted. Owner is the SID of the account that
// saved the key (or was at the console when Sentinel pushed it); "" means nobody in
// particular: a file from before 2.2.7, or a pushed key with no one logged on.
type dashRecord struct {
	Key   string `json:"key"`
	Owner string `json:"owner,omitempty"`
}

func encodeDashRecord(key, owner string) []byte {
	b, _ := json.Marshal(dashRecord{Key: key, Owner: owner})
	return b
}

// decodeDashRecord reads a record, or a bare key written by an older build (keys never
// start with "{").
func decodeDashRecord(b []byte) (key, owner string) {
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, "{") {
		var r dashRecord
		if json.Unmarshal([]byte(s), &r) == nil {
			return r.Key, r.Owner
		}
	}
	return s, ""
}

// DashKeyAllowed: may caller read, replace or clear the stored key? Administrators and
// SYSTEM always; otherwise only the account that owns it, or anyone while it has no owner.
// callerSID "" (identity unknown) is a stranger unless the key is unowned.
func DashKeyAllowed(owner, callerSID string, admin bool) bool {
	if admin || owner == "" {
		return true
	}
	return callerSID != "" && callerSID == owner
}
