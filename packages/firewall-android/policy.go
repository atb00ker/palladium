// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// PolicyVersion selects which destination semantics a document uses.
type PolicyVersion uint8

const (
	PolicyV1 PolicyVersion = 1
	PolicyV2 PolicyVersion = 2
)

func (v PolicyVersion) MarshalJSON() ([]byte, error) {
	switch v {
	case PolicyV1:
		return []byte("1"), nil
	case PolicyV2:
		return []byte("2"), nil
	default:
		return nil, errors.New("unknown policy version")
	}
}

func (v *PolicyVersion) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "1":
		*v = PolicyV1
	case "2":
		*v = PolicyV2
	default:
		return errors.New("policy version must be the integer 1 or 2")
	}
	return nil
}

// PolicyDocument is a rules document that preserves its semantics on export.
type PolicyDocument struct {
	Version PolicyVersion `json:"version,omitempty"`
	Apps    []AppRule     `json:"apps"`
}

func (d PolicyDocument) MarshalJSON() ([]byte, error) {
	type document PolicyDocument
	if d.Version == PolicyV1 {
		d.Version = 0
	}
	if d.Apps == nil {
		d.Apps = []AppRule{}
	}
	return json.Marshal(document(d))
}

func (d *PolicyDocument) UnmarshalJSON(data []byte) error {
	document := PolicyDocument{Version: PolicyV1}
	var apps []json.RawMessage
	if err := decodePolicyObject(data, map[string]any{"version": &document.Version, "apps": &apps}); err != nil {
		return err
	}
	document.Apps = make([]AppRule, 0, len(apps))
	for _, entry := range apps {
		app, err := decodePolicyApp(entry)
		if err != nil {
			return err
		}
		document.Apps = append(document.Apps, app)
	}
	*d = document
	return nil
}

func decodePolicyApp(data []byte) (AppRule, error) {
	var app AppRule
	var networks json.RawMessage
	err := decodePolicyObject(data, map[string]any{
		"app": &app.App, "mode": &app.Mode, "sites": &app.Sites,
		"networks": &networks, "skip_exit": &app.SkipExit,
	})
	if err != nil {
		return AppRule{}, err
	}
	if len(networks) != 0 && !bytes.Equal(networks, []byte("null")) {
		app.Networks = &Networks{}
		err = decodePolicyObject(networks, map[string]any{
			"wifi": &app.Networks.WiFi, "mobile": &app.Networks.Mobile,
		})
	}
	return app, err
}

func decodePolicyObject(data []byte, fields map[string]any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil {
		return err
	}
	if start != json.Delim('{') {
		return errors.New("policy fields must appear in an object")
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		field, _ := token.(string)
		target, known := fields[field]
		if !known {
			return fmt.Errorf("unknown policy field %q", field)
		}
		if target == nil {
			return fmt.Errorf("duplicate policy field %q", field)
		}
		fields[field] = nil
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if field != "networks" && bytes.Equal(value, []byte("null")) {
			return fmt.Errorf("policy field %q cannot be null", field)
		}
		if err := json.Unmarshal(value, target); err != nil {
			return fmt.Errorf("policy field %q: %w", field, err)
		}
	}
	_, err = decoder.Token()
	return err
}

// ParsePolicyDocument imports a document and validates it for evaluation.
func ParsePolicyDocument(data []byte) (PolicyDocument, *VersionedPolicy, error) {
	var document PolicyDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return PolicyDocument{}, nil, fmt.Errorf("rule document: %w", err)
	}
	policy, err := document.Validate()
	if err != nil {
		return PolicyDocument{}, nil, err
	}
	return document, policy, nil
}

// Validate compiles a document without activating it.
func (d PolicyDocument) Validate() (*VersionedPolicy, error) {
	if d.Version == 0 {
		d.Version = PolicyV1
	}
	if d.Version != PolicyV1 && d.Version != PolicyV2 {
		return nil, errors.New("unknown policy version")
	}
	policy, err := (Rules{Apps: d.Apps}).validate(d.Version)
	if err != nil {
		return nil, err
	}
	return &VersionedPolicy{version: d.Version, policy: policy}, nil
}

// VersionedPolicy decides flows by a validated document's policy version.
type VersionedPolicy struct {
	version PolicyVersion
	policy  *Policy
}

// Version returns the validated document's policy version.
func (p *VersionedPolicy) Version() PolicyVersion { return p.version }

// Policy returns the validated app rules for adapter lookups.
func (p *VersionedPolicy) Policy() *Policy { return p.policy }

// DestinationMatch records how the destination compared with the site list.
type DestinationMatch string

const (
	DestinationListed     DestinationMatch = "listed"
	DestinationUnmatched  DestinationMatch = "unmatched"
	DestinationUnresolved DestinationMatch = "unresolved"
)

// Decision records the verdict and, for v2 site modes, the destination match.
type Decision struct {
	Verdict
	DestinationMatch DestinationMatch `json:"destination_match,omitempty"`
}

// Verdict decides a connection from its app identity.
func (p *VersionedPolicy) Verdict(c Connection) Decision {
	var app *App
	if p.version == PolicyV2 || c.Path == Internet {
		app = p.policy.Find(c.App)
	}
	return p.VerdictFor(app, c)
}

// VerdictFor evaluates a rule selected by the adapter. An unmatched workload
// or an explicitly disabled firewall has no applicable rule.
func (p *VersionedPolicy) VerdictFor(app *App, c Connection) Decision {
	if p.version != PolicyV2 {
		return Decision{Verdict: p.policy.verdictFor(app, c)}
	}
	exit := ExitNone
	if c.Path == Internet {
		exit = ExitUse
		if app != nil && app.SkipExit {
			exit = ExitSkip
		}
	}
	if app == nil {
		return Decision{Verdict: Verdict{Allow: true, Exit: exit}}
	}
	reason, match := decideDestination(app, c)
	decision := Decision{Verdict: Verdict{Allow: reason == "", Exit: exit}, DestinationMatch: match}
	if reason != "" {
		decision.Reason = &reason
	}
	return decision
}

func decideDestination(app *App, c Connection) (Reason, DestinationMatch) {
	if !app.allowsMedium(c.Network) {
		return ReasonNetwork, ""
	}
	switch app.Mode {
	case Block:
		return ReasonApp, ""
	case Limit, Except:
		matched := matchDestination(app, c)
		switch {
		case app.Mode == Limit && matched != DestinationListed:
			return ReasonSites, matched
		case app.Mode == Except && matched == DestinationListed:
			return ReasonExcept, matched
		default:
			return "", matched
		}
	default:
		return "", ""
	}
}

func matchDestination(app *App, c Connection) DestinationMatch {
	if app.listsAddress(c.Destination) {
		return DestinationListed
	}
	if len(app.Domains) == 0 {
		return DestinationUnmatched
	}
	name, ok := policyDomain(c.Domain, PolicyV2)
	switch {
	case !ok:
		return DestinationUnresolved
	case app.Lists(name):
		return DestinationListed
	default:
		return DestinationUnmatched
	}
}

func policyDomain(text string, version PolicyVersion) (string, bool) {
	if version == PolicyV2 && strings.IndexFunc(text, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
		return "", false
	}
	return parseDomain(text)
}

// Preview reports a connection's decision before and after the proposed edit.
type Preview struct {
	Before Decision `json:"before"`
	After  Decision `json:"after"`
}

// Preview compares two policies without changing either of them.
func (p *VersionedPolicy) Preview(candidate *VersionedPolicy, c Connection) Preview {
	return Preview{Before: p.Verdict(c), After: candidate.Verdict(c)}
}
