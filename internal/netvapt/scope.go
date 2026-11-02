// Package netvapt drives the netprobe helper: it decides which networks may be
// probed, runs the helper, and merges its JSONL events into one record per
// device.
//
// Scope is deliberately narrower than netguard's, and in the opposite
// direction. netguard refuses every non-public address because the scanner must
// not wander into private space; this package refuses every address that is not
// the operator's own RFC1918 network, because a LAN tool must not wander out.
// The two rules together mean neither tool can be pointed at the other's
// territory by accident.
package netvapt

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
)

// Prefix length limits. /22 is 1024 addresses: large enough for a real
// segment, small enough that the worst-case packet count is reviewable. /32 is
// allowed on purpose: "check this one device" is a legitimate question, and
// refusing it would only push the operator to a /30 they did not mean.
const (
	MinPrefixBits = 22
	MaxPrefixBits = 32
)

var (
	// ErrNotPrivate rejects public, loopback, link-local and multicast space.
	ErrNotPrivate = fmt.Errorf("netvapt: target must be a private RFC1918 IPv4 network")
	// ErrPrefixSize rejects networks outside the /22../32 window.
	ErrPrefixSize = fmt.Errorf("netvapt: prefix must be /%d../%d", MinPrefixBits, MaxPrefixBits)
	// ErrNotOnInterface rejects a network the chosen interface is not attached to.
	// The interface itself exists, which is what makes routed mode an option.
	ErrNotOnInterface = fmt.Errorf("netvapt: that network is not configured on the interface")
	// ErrNoInterface rejects an interface name the host does not have (or has
	// down). Routed mode cannot rescue an interface that is not there.
	ErrNoInterface = fmt.Errorf("netvapt: no such interface")
)

// HostCount is the number of addresses a CIDR probe visits: everything but the
// network and broadcast address, with /31 and /32 counted truthfully.
func HostCount(raw string) int {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return 0
	}
	switch 32 - p.Bits() {
	case 0:
		return 1
	case 1:
		return 2
	default:
		return 1<<(32-p.Bits()) - 2
	}
}

// ValidateCIDR parses and bounds an operator-supplied network. The returned
// prefix is masked, so 192.168.1.77/24 becomes 192.168.1.0/24.
func ValidateCIDR(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("netvapt: %q is not a CIDR: %w", raw, err)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%w: %q is not IPv4", ErrNotPrivate, raw)
	}
	if p.Bits() < MinPrefixBits || p.Bits() > MaxPrefixBits {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrPrefixSize, raw)
	}
	p = p.Masked()
	addr := p.Addr()
	if !addr.IsPrivate() {
		return netip.Prefix{}, fmt.Errorf("%w: %s", ErrNotPrivate, addr)
	}
	return p, nil
}

// PrefixOnInterface reports whether ifaceName is up and carries an address
// inside p. This is the attachment gate: a network you are not on is not a
// network you may enumerate.
func PrefixOnInterface(ifaceName string, p netip.Prefix) (bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, iface := range ifaces {
		if iface.Name != ifaceName {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			return false, fmt.Errorf("%w: %s is down", ErrNoInterface, ifaceName)
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return false, err
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			if ip.Unmap().Is4() && p.Contains(ip.Unmap()) {
				return true, nil
			}
		}
		return false, fmt.Errorf("%w: %s", ErrNotOnInterface, ifaceName)
	}
	return false, fmt.Errorf("%w: no interface named %q", ErrNoInterface, ifaceName)
}

// InterfaceNames lists the interfaces the UI can offer, up interfaces only.
func InterfaceNames() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		out = append(out, iface.Name)
	}
	sort.Strings(out)
	return out
}

// Interface is one interface, the address that carries it, and the networks the
// tool may offer for it. The UI prefills the run form from this so the operator
// picks a network that is actually attached instead of typing one from memory.
type Interface struct {
	Name    string
	Address string
	CIDRs   []string
}

// scannablePrefixes returns the networks worth offering for one interface
// address.
//
// A run must target /22../32, but an interface is usually coarser than that — a
// /16 or a /20 is normal for a container network, and even a home LAN can be
// /16. Refusing those made the picklist empty on a perfectly usable interface,
// so a coarse prefix yields the /24 that contains the address (the common LAN
// shape) and the operator can type a different one in the form. Loopback and
// public addresses yield nothing: this tool never offers them.
func scannablePrefixes(addr netip.Addr, ones int) []netip.Prefix {
	if !addr.Is4() || !addr.IsPrivate() {
		return nil
	}
	if ones >= MinPrefixBits && ones <= MaxPrefixBits {
		return []netip.Prefix{netip.PrefixFrom(addr, ones).Masked()}
	}
	if ones < MinPrefixBits {
		return []netip.Prefix{netip.PrefixFrom(addr, 24).Masked()}
	}
	return nil
}

// Interfaces returns every up, non-loopback interface that carries a private
// IPv4 address, with the networks it can be scanned as.
func Interfaces() []Interface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]Interface, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		entry := Interface{Name: iface.Name}
		seen := map[string]bool{}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok || !ip.Unmap().Is4() || !ip.Unmap().IsPrivate() {
				continue
			}
			ones, _ := ipnet.Mask.Size()
			for _, p := range scannablePrefixes(ip.Unmap(), ones) {
				if s := p.String(); !seen[s] {
					seen[s] = true
					entry.CIDRs = append(entry.CIDRs, s)
				}
			}
			if entry.Address == "" {
				entry.Address = netip.PrefixFrom(ip.Unmap(), ones).String()
			}
		}
		if len(entry.CIDRs) > 0 {
			out = append(out, entry)
		}
	}
	return out
}
