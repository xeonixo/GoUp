package monitor

import (
	"net"
	"net/url"

	"golang.org/x/net/idna"
)

// hostIDNA maps like a browser, but allows underscores: names such as "_dmarc.müller.de" are
// common in DNS monitors.
var hostIDNA = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.StrictDomainName(false))

// asciiHost converts an international host name to the form that DNS, TLS and HTTP expect. The
// checkers call it, not the store, so the UI keeps showing what was typed. ASCII names, IP
// literals and names that cannot be converted are returned unchanged.
func asciiHost(host string) string {
	if isASCIIString(host) {
		return host
	}
	ascii, err := hostIDNA.ToASCII(host)
	if err != nil || ascii == "" {
		return host
	}
	return ascii
}

func asciiHostPort(target string) string {
	host, port, err := net.SplitHostPort(target)
	if err != nil || isASCIIString(host) {
		return target
	}
	return net.JoinHostPort(asciiHost(host), port)
}

func asciiURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := parsed.Hostname()
	ascii := asciiHost(host)
	if ascii == host {
		return raw
	}
	if port := parsed.Port(); port != "" {
		ascii = net.JoinHostPort(ascii, port)
	}
	parsed.Host = ascii
	return parsed.String()
}
