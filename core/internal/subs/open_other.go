//go:build !darwin

package subs

func Open(dir string) (*Store, error) {
	return openStore(dir, protect, unprotect, secureDirectory)
}

// OpenForTest opens a fixture using the platform's usual store protection.
func OpenForTest(dir string) (*Store, error) { return Open(dir) }
