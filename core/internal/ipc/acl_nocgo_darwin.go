//go:build !cgo

package ipc

import "errors"

func checkDarwinACL(string, int) error {
	return errors.New("Darwin ACL verification requires a cgo build")
}
