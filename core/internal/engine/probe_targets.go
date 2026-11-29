//go:build windows || darwin

package engine

func probeTargets(verify string) []string {
	if verify == "" {
		return []string{"1.1.1.1:443", "8.8.8.8:443"}
	}
	return []string{verify}
}
