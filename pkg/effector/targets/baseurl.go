package targets

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ErrInvalidBaseURL is returned (wrapped) by NormalizeBaseURL.
var ErrInvalidBaseURL = errors.New("invalid effector base URL")

// defaultPorts are the ports dropped by NormalizeBaseURL, per scheme.
var defaultPorts = map[string]string{"http": "80", "https": "443"}

// NormalizeBaseURL returns the canonical form of an effector base URL, used to compare the
// URL an admin set for an agent with the `public_url` an instance registers:
//
//   - the scheme must be http or https and is lowercased;
//   - the host is required and lowercased;
//   - the scheme's default port (:80 for http, :443 for https) is removed;
//   - trailing slashes are removed from the path;
//   - a query, fragment or userinfo is rejected;
//   - an IPv6 zone ("[fe80::1%25en0]") is rejected: the canonical form could not be parsed back.
//
// Whether http is acceptable (CCF_EFFECTOR_ALLOW_INSECURE_WEBHOOKS) is the caller's policy.
func NormalizeBaseURL(raw string) (string, error) {
	if strings.TrimSpace(raw) != raw || raw == "" {
		return "", fmt.Errorf("%w %q: empty or surrounded by whitespace", ErrInvalidBaseURL, raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w %q: %w", ErrInvalidBaseURL, raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if _, ok := defaultPorts[scheme]; !ok {
		return "", fmt.Errorf("%w %q: scheme must be http or https", ErrInvalidBaseURL, raw)
	}
	if u.Opaque != "" {
		return "", fmt.Errorf("%w %q: not an absolute URL with a host", ErrInvalidBaseURL, raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w %q: userinfo is not allowed", ErrInvalidBaseURL, raw)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Errorf("%w %q: a query is not allowed", ErrInvalidBaseURL, raw)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return "", fmt.Errorf("%w %q: a fragment is not allowed", ErrInvalidBaseURL, raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("%w %q: host is required", ErrInvalidBaseURL, raw)
	}
	if strings.Contains(host, "%") {
		// url.Parse unescapes "%25" in an IPv6 zone; written back unescaped, the URL no longer parses.
		return "", fmt.Errorf("%w %q: an IPv6 zone is not allowed", ErrInvalidBaseURL, raw)
	}
	port := u.Port()
	if port == defaultPorts[scheme] {
		port = ""
	}
	if strings.HasSuffix(u.Host, ":") {
		// "https://host:" has an empty port; treat it as none.
		port = ""
	}
	hostport := host
	if strings.Contains(host, ":") {
		hostport = "[" + host + "]" // IPv6 literal
	}
	if port != "" {
		hostport = net.JoinHostPort(host, port)
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	return scheme + "://" + hostport + path, nil
}
