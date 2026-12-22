//go:build !windows

package winsvc

import "context"

// Run always fails: there is no Windows service manager here.
func Run(string, func(context.Context) error) error { return ErrNotService }
