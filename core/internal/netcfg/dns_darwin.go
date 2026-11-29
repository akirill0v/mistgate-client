//go:build cgo

package netcfg

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdlib.h>

static int publishDNS(SCDynamicStoreRef store, CFStringRef key, CFArrayRef servers) {
    const void *keys[] = {
        kSCPropNetDNSServerAddresses,
        kSCPropNetDNSSupplementalMatchDomains,
        kSCPropNetDNSSupplementalMatchOrders,
        CFSTR("SupplementalMatchDomainsNoSearch"),
    };
    const void *domain[] = {CFSTR("")}; // wildcard supplemental resolver
    CFArrayRef domains = CFArrayCreate(NULL, domain, 1, &kCFTypeArrayCallBacks);
    int priority = 1;
    CFNumberRef order = CFNumberCreate(NULL, kCFNumberIntType, &priority);
    const void *orders[] = {order};
    CFArrayRef orderList = CFArrayCreate(NULL, orders, 1, &kCFTypeArrayCallBacks);
    const void *values[] = {servers, domains, orderList, kCFBooleanTrue};
    CFDictionaryRef dns = CFDictionaryCreate(NULL, keys, values, 4,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int status = SCDynamicStoreAddTemporaryValue(store, key, dns) ? 0 : SCError();
    CFRelease(dns);
    CFRelease(orderList);
    CFRelease(order);
    CFRelease(domains);
    return status;
}

static SCDynamicStoreRef createStore(void) {
    return SCDynamicStoreCreate(NULL, CFSTR("Mistgate"), NULL, NULL);
}
*/
import "C"

import (
	"context"
	"fmt"
	"net/netip"
	"unsafe"
)

const dnsSupported = true

func cfString(s string) C.CFStringRef {
	p := C.CString(s)
	defer C.free(unsafe.Pointer(p))
	return C.CFStringCreateWithCString(0, p, C.kCFStringEncodingUTF8)
}

func setTunnelDNS(ctx context.Context, name string, addrs []netip.Addr) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store := C.createStore()
	if store == 0 {
		return nil, fmt.Errorf("open SystemConfiguration: %d", C.SCError())
	}
	key := cfString("State:/Network/Service/com.mistgate.tunnel." + name + "/DNS")
	servers := C.CFArrayCreateMutable(0, 0, &C.kCFTypeArrayCallBacks)
	for _, addr := range addrs {
		s := cfString(addr.String())
		C.CFArrayAppendValue(servers, unsafe.Pointer(s))
		C.CFRelease(C.CFTypeRef(s))
	}
	status := C.publishDNS(store, key, C.CFArrayRef(servers))
	C.CFRelease(C.CFTypeRef(servers))
	if status != 0 {
		C.CFRelease(C.CFTypeRef(key))
		C.CFRelease(C.CFTypeRef(store))
		return nil, fmt.Errorf("publish supplemental DNS: %d", status)
	}
	C.CFRelease(C.CFTypeRef(key))
	return func() error {
		// Close only our session; configd removes its temporary key, including
		// on process exit. Never remove another session's value by key name.
		C.CFRelease(C.CFTypeRef(store))
		return nil
	}, nil
}
