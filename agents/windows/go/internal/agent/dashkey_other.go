//go:build !windows

package agent

func SaveDashKey(k string) error                 { return nil }
func SaveDashKeyFor(k, owner string) error       { return nil }
func LoadDashKey() (string, error)               { return "", nil }
func LoadDashKeyRecord() (string, string, error) { return "", "", nil }
func ConsoleUserSID() string                     { return "" }
