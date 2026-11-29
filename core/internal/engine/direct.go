package engine

import "net/netip"

// directAddressAllowed reports whether a public destination may use the direct path.
// The filter is platform-independent, so every OS shares this one copy.
func directAddressAllowed(address netip.Addr) bool {
	return address.IsValid() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() &&
		!address.IsLinkLocalMulticast() && !address.IsMulticast() && !address.IsUnspecified()
}
