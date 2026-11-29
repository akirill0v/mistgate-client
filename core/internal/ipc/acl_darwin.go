//go:build cgo

package ipc

/*
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <unistd.h>

static int check_acl(const char *path, int fd) {
    filesec_t sec = filesec_init();
    if (!sec) return errno;
    struct stat st;
    int rc = fd < 0 ? lstatx_np(path, &st, sec) : fstatx_np(fd, &st, sec);
    int err = rc == 0 ? 0 : errno;
    if (rc == 0) {
        acl_t acl;
        if (filesec_get_property(sec, FILESEC_ACL, &acl) == 0) {
            acl_entry_t entry;
            if (acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) == 0) err = EPERM;
            else if (errno != EINVAL) err = errno;
            acl_free(acl);
        } else if (errno != ENOENT) {
            err = errno;
        }
    }
    filesec_free(sec);
    return err;
}
*/
import "C"

import (
	"fmt"
	"syscall"
	"unsafe"
)

func checkDarwinACL(path string, fd int) error {
	name := C.CString(path)
	defer C.free(unsafe.Pointer(name))
	if errno := C.check_acl(name, C.int(fd)); errno != 0 {
		return fmt.Errorf("unsafe or unverifiable ACL on %s: %v", path, syscall.Errno(errno))
	}
	return nil
}
