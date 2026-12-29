// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

// Package firewall implements per-application network rules for an Android VPN.
// It decides which flows to drop, forward using gVisor and a host dialer, or
// hand to a secondary VPN route. Its rule vectors are shared with Linux.
package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Mode is an app rule's mode.
type Mode string

const (
	// Allow is Allow Everything.
	Allow Mode = "allow"
	// Block is Block Everything.
	Block Mode = "block"
	// Limit is Only These Sites.
	Limit Mode = "limit"
	// Except is Everything Except These Sites.
	Except Mode = "except"
)

// Rules is the rule document as stored.
type Rules struct {
	Apps []AppRule `json:"apps"`
}

// AppRule is one app's rule as stored.
type AppRule struct {
	App      string    `json:"app"`
	Mode     Mode      `json:"mode"`
	Sites    []string  `json:"sites,omitempty"`
	Networks *Networks `json:"networks,omitempty"`
	SkipExit bool      `json:"skip_exit,omitempty"`
}

// Networks says which underlying networks an app may use. Both fields are
// required when the object is present.
type Networks struct {
	WiFi   *bool `json:"wifi"`
	Mobile *bool `json:"mobile"`
}

// ParseRules reads a rule document, refusing unknown fields, then validates
// it.
func ParseRules(data []byte) (Rules, *Policy, error) {
	var rules Rules
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rules); err != nil {
		return Rules{}, nil, fmt.Errorf("rule document: %w", err)
	}
	if decoder.More() {
		return Rules{}, nil, errors.New("rule document: trailing data")
	}
	policy, err := rules.Validate()
	if err != nil {
		return Rules{}, nil, err
	}
	return rules, policy, nil
}

// App is a validated app rule.
type App struct {
	App      string
	Mode     Mode
	Prefixes []netip.Prefix
	Domains  []string
	WiFi     bool
	Mobile   bool
	SkipExit bool
}

// Lists reports whether a listed domain covers name: the domain itself and
// its subdomains.
func (a *App) Lists(name string) bool {
	for _, domain := range a.Domains {
		if covers(domain, name) {
			return true
		}
	}
	return false
}

// NeedsFlowName reports whether a visible name can change the address-only decision.
func (a *App) NeedsFlowName(destination netip.Addr) bool {
	return (a.Mode == Limit || a.Mode == Except) && len(a.Domains) != 0 && !a.listsAddress(destination)
}

func (a *App) listsAddress(destination netip.Addr) bool {
	for _, prefix := range a.Prefixes {
		if prefix.Contains(destination) {
			return true
		}
	}
	return false
}

func covers(domain, name string) bool {
	if name == domain {
		return true
	}
	rest, ok := strings.CutSuffix(name, domain)
	return ok && strings.HasSuffix(rest, ".")
}

// Policy is a validated rule document, in document order. It is the only
// form the filter enforces.
type Policy struct {
	Apps        []App
	restrictive bool
}

// Validate checks the document the way the Linux helper does: a valid app
// name, one rule per app, sites only and always for site modes, and
// every site a domain name or a CIDR.
func (r Rules) Validate() (*Policy, error) {
	return r.validate(PolicyV1)
}

func (r Rules) validate(version PolicyVersion) (*Policy, error) {
	seen := make(map[string]bool, len(r.Apps))
	policy := &Policy{Apps: make([]App, 0, len(r.Apps))}
	for _, rule := range r.Apps {
		if !validApp(rule.App) {
			return nil, fmt.Errorf("%q is not an application ID or an absolute executable path", rule.App)
		}
		if seen[rule.App] {
			return nil, fmt.Errorf("%s has more than one rule", rule.App)
		}
		seen[rule.App] = true
		switch rule.Mode {
		case Allow, Block:
			if len(rule.Sites) > 0 {
				return nil, fmt.Errorf("%s lists sites without using Only These Sites or Everything Except These Sites", rule.App)
			}
		case Limit, Except:
			if len(rule.Sites) == 0 {
				return nil, fmt.Errorf("%s defines a site rule but lists no sites", rule.App)
			}
		default:
			return nil, fmt.Errorf("%s has the unknown mode %q", rule.App, rule.Mode)
		}
		app := App{App: rule.App, Mode: rule.Mode, WiFi: true, Mobile: true, SkipExit: rule.SkipExit}
		if rule.Networks != nil {
			if rule.Networks.WiFi == nil || rule.Networks.Mobile == nil {
				return nil, fmt.Errorf("%s: networks needs both wifi and mobile", rule.App)
			}
			app.WiFi, app.Mobile = *rule.Networks.WiFi, *rule.Networks.Mobile
		}
		for _, site := range rule.Sites {
			if prefix, ok := parsePrefix(site, version); ok {
				app.Prefixes = append(app.Prefixes, prefix)
			} else if domain, ok := policyDomain(site, version); ok {
				app.Domains = append(app.Domains, domain)
			} else {
				return nil, fmt.Errorf("%q for %s is neither a domain name nor a CIDR", site, rule.App)
			}
		}
		slices.SortFunc(app.Prefixes, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		app.Prefixes = slices.Compact(app.Prefixes)
		slices.Sort(app.Domains)
		app.Domains = slices.Compact(app.Domains)
		policy.Apps = append(policy.Apps, app)
		policy.restrictive = policy.restrictive || app.Mode != Allow || !app.WiFi || !app.Mobile
	}
	return policy, nil
}

// validApp accepts what the Linux helper accepts: an Android package name,
// a desktop application ID, or an absolute executable path.
func validApp(app string) bool {
	if app == "" || len(app) > 255 {
		return false
	}
	for _, r := range app {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return false
		}
	}
	if strings.HasPrefix(app, "/") {
		if strings.HasSuffix(app, "/") {
			return false
		}
		for _, part := range strings.Split(app, "/") {
			if part == "." || part == ".." {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(app, ".") || strings.HasPrefix(app, "-") {
		return false
	}
	for i := 0; i < len(app); i++ {
		c := app[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// parsePrefix reads a CIDR or a bare address (a host prefix) and clears the
// host bits.
func parsePrefix(text string, version PolicyVersion) (netip.Prefix, bool) {
	addrText, bitsText, hasBits := strings.Cut(text, "/")
	addr, err := netip.ParseAddr(addrText)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	bits := addr.BitLen()
	if hasBits {
		if version == PolicyV2 && bitsText != "" {
			bitsText = strings.TrimLeft(bitsText, "0")
			if bitsText == "" {
				bitsText = "0"
			}
		}
		if bitsText == "" || len(bitsText) > 3 {
			return netip.Prefix{}, false
		}
		n := 0
		for i := 0; i < len(bitsText); i++ {
			if bitsText[i] < '0' || bitsText[i] > '9' {
				return netip.Prefix{}, false
			}
			n = n*10 + int(bitsText[i]-'0')
		}
		if n > bits {
			return netip.Prefix{}, false
		}
		bits = n
	}
	prefix, err := addr.Prefix(bits)
	return prefix, err == nil
}

// parseDomain returns a lowercase domain name without the trailing dot.
func parseDomain(text string) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(text, "."))
	if name == "" || len(name) > 253 {
		return "", false
	}
	numeric := true
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			if !isAlnum(label[i]) && label[i] != '-' {
				return "", false
			}
			if label[i] < '0' || label[i] > '9' {
				numeric = false
			}
		}
	}
	// A name made only of digits and dots is an address, not a domain.
	if numeric {
		return "", false
	}
	return name, true
}

// Find returns the rule for an app.
func (p *Policy) Find(app string) *App {
	if p == nil {
		return nil
	}
	for i := range p.Apps {
		if p.Apps[i].App == app {
			return &p.Apps[i]
		}
	}
	return nil
}

// Path describes the route to a peer. Under legacy semantics only internet
// routes are filtered.
type Path string

const (
	Internet  Path = "internet"
	Tailnet   Path = "tailnet"
	LAN       Path = "lan"
	DNS       Path = "dns"
	LinkLocal Path = "link_local"
)

// Medium is the underlying network type.
type Medium string

const (
	WiFi   Medium = "wifi"
	Mobile Medium = "mobile"
)

// Reason says why an attempt was blocked; Activity shows it.
type Reason string

const (
	// ReasonApp is Block Everything.
	ReasonApp Reason = "app"
	// ReasonNetwork is a network the app may not use.
	ReasonNetwork Reason = "network"
	// ReasonSites is Only These Sites with a destination that is not listed.
	ReasonSites Reason = "sites"
	// ReasonExcept is Everything Except These Sites with a listed destination.
	ReasonExcept Reason = "except"
)

// Exit says whether internet traffic uses the exit node: none off the
// internet, skip for Skip Exit Node, use otherwise.
type Exit string

const (
	ExitNone Exit = "none"
	ExitUse  Exit = "use"
	ExitSkip Exit = "skip"
)

// Connection is one connection attempt, as the shared test vectors describe
// it. App is empty when there is no applicable workload identity.
type Connection struct {
	App         string     `json:"app,omitempty"`
	Destination netip.Addr `json:"destination"`
	Domain      string     `json:"domain,omitempty"` // A visible name observed on this flow.
	Path        Path       `json:"path"`
	Network     Medium     `json:"network,omitempty"`
}

// Verdict is what the rules decide for one connection.
type Verdict struct {
	Allow  bool    `json:"allow"`
	Reason *Reason `json:"reason"`
	Exit   Exit    `json:"exit"`
}

// Verdict decides one connection; the Linux helper implements the same
// function and the shared vectors check both.
func (p *Policy) Verdict(c Connection) Verdict {
	if c.Path != Internet {
		return Verdict{Allow: true, Exit: ExitNone}
	}
	return p.verdictFor(p.Find(c.App), c)
}

func (p *Policy) verdictFor(app *App, c Connection) Verdict {
	if c.Path != Internet {
		return Verdict{Allow: true, Exit: ExitNone}
	}
	if app == nil {
		return Verdict{Allow: true, Exit: ExitUse}
	}
	exit := ExitUse
	if app.SkipExit {
		exit = ExitSkip
	}
	deny := func(reason Reason) Verdict { return Verdict{Reason: &reason, Exit: exit} }
	if !app.allowsMedium(c.Network) {
		return deny(ReasonNetwork)
	}
	switch app.Mode {
	case Block:
		return deny(ReasonApp)
	case Limit, Except:
		listed := app.listsAddress(c.Destination) || (c.Domain != "" && app.Lists(c.Domain))
		if app.Mode == Limit && !listed {
			return deny(ReasonSites)
		}
		if app.Mode == Except && listed {
			return deny(ReasonExcept)
		}
	}
	return Verdict{Allow: true, Exit: exit}
}

func (a *App) allowsMedium(medium Medium) bool {
	switch medium {
	case WiFi:
		return a.WiFi
	case Mobile:
		return a.Mobile
	default:
		return true
	}
}
