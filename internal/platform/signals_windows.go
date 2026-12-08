//go:build windows

package platform

// IgnoreSIGPIPE is a no-op on Windows, which has no SIGPIPE signal.
func IgnoreSIGPIPE() {}
