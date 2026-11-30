package engine

import (
	"net/netip"
	"slices"

	"github.com/mistgate/mistgate-client/core/internal/geo"
	"github.com/mistgate/mistgate-client/core/internal/profile"
	"github.com/mistgate/mistgate-client/core/internal/settings"
)

func (r *Real) routeSettings() settings.Settings {
	if r.settings == nil {
		return settings.Settings{KillSwitch: "off"}
	}
	return r.settings()
}

func (r *Real) darwinRouteRegion(conf settings.Settings) string {
	region := conf.RouteRegion
	if region == "" {
		region = "auto"
	}
	if region == "auto" {
		region = r.autoRegionValue()
	}
	if region == "auto" || region == "none" || !geo.ValidRegion(region) {
		return ""
	}
	return region
}

func (r *Real) darwinRoutePolicy(p profile.Profile, supports func(netip.Addr) bool) (func(netip.Addr, string, []string) bool, func() bool, func(string) (bool, netip.AddrPort)) {
	var probes []netip.Addr
	// Include defaults even when the protocol replaces a custom verification target.
	for _, text := range append(probeTargets(p.Verify), probeTargets("")...) {
		if addr, err := netip.ParseAddrPort(text); err == nil {
			probes = append(probes, addr.Addr())
		}
	}
	direct := func(addr netip.Addr, name string, remembered []string) bool {
		if slices.Contains(probes, addr) {
			return false
		}
		conf := r.routeSettings()
		var region *geo.Set
		if conf.RouteMode == "smart" {
			if cc := r.darwinRouteRegion(conf); cc != "" && r.geo != nil {
				region, _ = r.geo.Region(cc)
			}
		}
		return directByRulesNames(addr, name, remembered, conf.RouteMode, region, r.geo.ActiveSiteRules())
	}
	hasSites := func() bool {
		rules := r.geo.ActiveSiteRules()
		if rules == nil {
			return false
		}
		switch r.routeSettings().RouteMode {
		case "smart":
			return rules.HasDirect || rules.HasBlock
		case "selected":
			return rules.HasVPN || rules.HasBlock
		}
		return false
	}
	names := func(name string) (bool, netip.AddrPort) {
		return r.darwinNameRoute(r.routeSettings(), p.PanelSplit, name, supports)
	}
	return direct, hasSites, names
}

// In Everything, panel ad rules are DNS-only, even if a tracker reads the TCP hostname.
func (r *Real) darwinFlowBlocks() bool {
	mode := r.routeSettings().RouteMode
	return mode == "smart" || mode == "selected"
}

func (r *Real) darwinNameIsDirect(name string) bool {
	conf := r.routeSettings()
	var rules *geo.SiteRules
	if r.geo != nil {
		rules = r.geo.ActiveSiteRules()
	}
	route, _ := geo.DecideName(name, conf.RouteMode, r.darwinRouteRegion(conf), rules)
	return route == geo.NameDirect
}

func (r *Real) darwinNameRoute(conf settings.Settings, split []profile.DNSSplit, name string, supports func(netip.Addr) bool) (bool, netip.AddrPort) {
	rules := r.geo.ActiveSiteRules()
	region := r.darwinRouteRegion(conf)
	route, _ := geo.DecideName(name, conf.RouteMode, region, rules)
	if route == geo.NameDirect {
		resolver := nameResolver(name, region, split, func(collection string) bool { return rules.InPanelSite(collection, name) })
		if resolver.IsValid() && supports(resolver.Addr()) {
			return false, resolver
		}
	}
	return route == geo.NameBlock, netip.AddrPort{}
}

func (r *Real) EffectiveRoute(conf settings.Settings) string {
	switch conf.RouteMode {
	case "selected":
		return "selected"
	case "all":
		return "all"
	}
	region := r.darwinRouteRegion(conf)
	if !geo.ValidRegion(region) || r.geo == nil {
		return "smart"
	}
	if _, available := r.geo.Region(region); !available {
		return "smart"
	}
	return "smart:" + region
}
func (r *Real) Routes(conf settings.Settings) geo.Routes {
	return r.geo.Routes(conf.RouteMode, conf.RouteRegion, r.autoRegionValue())
}
func (r *Real) CheckSite(conf settings.Settings, name string) geo.Check {
	r.mu.Lock()
	run := r.run
	var split []profile.DNSSplit
	var supports func(netip.Addr) bool
	if run != nil && run.bridge != nil {
		split = run.profile.PanelSplit
		supports = run.bridge.canDirect
	}
	r.mu.Unlock()
	if supports == nil {
		supports = func(netip.Addr) bool { return true }
	}
	_, resolver := r.darwinNameRoute(conf, split, name, supports)
	return r.geo.CheckName(conf.RouteMode, r.darwinRouteRegion(conf), name, resolver.IsValid())
}
