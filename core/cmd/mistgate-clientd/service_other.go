//go:build !windows && !darwin

package main

import (
	"context"
	"errors"
	"os"
	"time"
)

func isLocalSystemProcess() bool { return false }
func allowAccount(sid string) error {
	return errors.New("allow: not supported on this OS")
}
func runAsService(run func(context.Context, <-chan time.Duration) error) (bool, error) {
	return false, nil
}
func serviceStderrTo(file *os.File) {}
func install(args []string) error   { return errors.New("install: not supported on this OS") }
func uninstall(_ ...string) error   { return errors.New("uninstall: not supported on this OS") }
