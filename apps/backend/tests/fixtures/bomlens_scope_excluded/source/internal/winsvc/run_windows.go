package winsvc

import "golang.org/x/sys/windows"

// Run is built on windows only.
func Run() { _ = windows.GetCurrentProcessId() }
