// The names on the Relay's one server certificate (ADR-0031 §2).
package main

import (
	"fmt"
	"net"
	"strings"
)

// maxDetectedAddresses bounds how many of the host's addresses the certificate
// names: a host with many service addresses (an IPVS dummy interface, say) must
// not grow the leaf without bound. The configured names and loopback are never
// counted against it, and tls.extra_names carries its own cap of 32, enforced
// when the configuration loads (RC-47).
const maxDetectedAddresses = 64

// serverCertNames is the SAN set for the Relay's server certificate.
type serverCertNames struct {
	DNSNames    []string
	IPAddresses []net.IP
	// Omitted counts detected addresses left off because of maxDetectedAddresses.
	Omitted int
}

// serverCertificateNames returns the names the server certificate carries:
// tls.hostname, the advertised host and every tls.extra_names entry (RC-46),
// loopback once, and up to maxDetectedAddresses of the host's usable unicast
// addresses, IPv4 first because a relay-daemon cannot dial an IPv6 literal
// without a server name override. Link-local addresses are skipped: a SAN
// cannot carry an IPv6 zone, and 169.254/16 is unstable. Addresses are read
// once, so a new one needs a restart. When interfaceAddrs fails, the
// configured names and loopback are returned beside the error.
func serverCertificateNames(hostname, advertisedHost string, extraNames []string, interfaceAddrs func() ([]net.Addr, error)) (serverCertNames, error) {
	var names serverCertNames
	seen := map[string]bool{}
	add := func(ip net.IP) {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		if seen[ip.String()] {
			return
		}
		seen[ip.String()] = true
		names.IPAddresses = append(names.IPAddresses, ip)
	}

	addName := func(s string) {
		if s == "" {
			return
		}
		if ip := net.ParseIP(s); ip != nil {
			add(ip)
			return
		}
		for _, d := range names.DNSNames {
			if strings.EqualFold(d, s) {
				return
			}
		}
		names.DNSNames = append(names.DNSNames, s)
	}

	addName(hostname)
	addName(advertisedHost)
	for _, e := range extraNames {
		addName(e)
	}
	add(net.IPv4(127, 0, 0, 1))
	add(net.IPv6loopback)

	addrs, err := interfaceAddrs()
	if err != nil {
		return names, fmt.Errorf("list this host's addresses: %w", err)
	}

	var v4, v6 []net.IP
	for _, a := range addrs {
		var ip net.IP
		switch a := a.(type) {
		case *net.IPNet:
			ip = a.IP
		case *net.IPAddr:
			ip = a.IP
		}
		if !usableDetectedAddress(ip) || seen[ip.String()] {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			seen[ip4.String()] = true
			v4 = append(v4, ip4)
			continue
		}
		seen[ip.String()] = true
		v6 = append(v6, ip)
	}

	detected := append(v4, v6...)
	if len(detected) > maxDetectedAddresses {
		names.Omitted = len(detected) - maxDetectedAddresses
		detected = detected[:maxDetectedAddresses]
	}
	names.IPAddresses = append(names.IPAddresses, detected...)
	return names, nil
}

func usableDetectedAddress(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsInterfaceLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}

// ipStrings renders addresses for the startup log.
func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}
