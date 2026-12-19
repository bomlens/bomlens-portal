//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// platformNote is compiled into the windows build only, so golang.org/x/sys
// is a dependency of that platform and of no other.
func platformNote() string {
	return fmt.Sprint(windows.GetCurrentProcessId())
}
