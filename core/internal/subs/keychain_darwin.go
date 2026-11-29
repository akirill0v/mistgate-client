//go:build cgo

package subs

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <string.h>

// System launch daemons use the file-based System Keychain, not a login or
// Data Protection keychain. Keep all key material out of command arguments.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus system_key(unsigned char *key, bool create) {
    static const char service[] = "com.mistgate.client.subscriptions";
    static const char account[] = "aes-256-v1";
    SecKeychainRef chain = NULL;
    OSStatus status = SecKeychainOpen("/Library/Keychains/System.keychain", &chain);
    if (status != errSecSuccess) return status;

    UInt32 length = 0;
    void *data = NULL;
    status = SecKeychainFindGenericPassword(chain, sizeof(service)-1, service,
        sizeof(account)-1, account, &length, &data, NULL);
    bool added = false;
    if (status == errSecItemNotFound && create) {
        status = SecRandomCopyBytes(kSecRandomDefault, 32, key);
        if (status == errSecSuccess) {
            status = SecKeychainAddGenericPassword(chain, sizeof(service)-1, service,
                sizeof(account)-1, account, 32, key, NULL);
        }
        added = status == errSecSuccess;
        // Another process can win creation; load its key, never replace it.
        if (status == errSecDuplicateItem) {
            status = SecKeychainFindGenericPassword(chain, sizeof(service)-1, service,
                sizeof(account)-1, account, &length, &data, NULL);
        }
    }
    if (status == errSecSuccess && !added) {
        if (data != NULL && length == 32) memcpy(key, data, 32);
        else status = errSecDecode;
    }
    if (data != NULL) SecKeychainItemFreeContent(NULL, data);
    CFRelease(chain);
    return status;
}

static OSStatus disable_keychain_ui(void) {
    return SecKeychainSetUserInteractionAllowed(false);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

// A headless daemon cannot answer Keychain prompts. Legacy Keychain UI
// policy is process-wide; set it once and leave interaction disabled.
var disableKeychainUI = sync.OnceValue(func() C.OSStatus { return C.disable_keychain_ui() })

func systemKeychainKey(create bool) (key [32]byte, err error) {
	if os.Geteuid() != 0 {
		return key, errors.New("System Keychain access requires the root daemon")
	}
	if status := disableKeychainUI(); status != 0 {
		return key, fmt.Errorf("disable Keychain interaction (OSStatus %d)", status)
	}
	if status := C.system_key((*C.uchar)(&key[0]), C.bool(create)); status != 0 {
		return [32]byte{}, keychainStatusError(int32(status))
	}
	return key, nil
}

func keychainStatusError(status int32) error {
	if status == int32(C.errSecInteractionNotAllowed) || status == int32(C.errSecAuthFailed) {
		return fmt.Errorf("access System Keychain subscription key (OSStatus %d: daemon binary is not trusted by the existing System Keychain item ACL)", status)
	}
	return fmt.Errorf("access System Keychain subscription key (OSStatus %d)", status)
}
