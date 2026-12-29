// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type migrationVectors struct {
	Legacy   json.RawMessage `json:"legacy"`
	Retained json.RawMessage `json:"retained"`
	Cases    []struct {
		Name       string     `json:"name"`
		Connection Connection `json:"connection"`
		Legacy     Decision   `json:"legacy"`
		Candidate  Decision   `json:"candidate"`
		Retained   Decision   `json:"retained"`
	} `json:"cases"`
}

func TestSharedDestinationPolicy(t *testing.T) {
	data, err := os.ReadFile("../../spec/firewall/policy-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Rules json.RawMessage `json:"rules"`
		Cases []struct {
			Name       string     `json:"name"`
			Connection Connection `json:"connection"`
			Expect     Decision   `json:"expect"`
			Disabled   bool       `json:"disabled"`
		} `json:"cases"`
		Migration        migrationVectors `json:"migration"`
		InvalidDocuments []string         `json:"invalid_documents"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	_, policy, err := ParsePolicyDocument(vectors.Rules)
	if err != nil {
		t.Fatal(err)
	}
	if policy.Version() != PolicyV2 || len(vectors.Cases) == 0 || len(vectors.InvalidDocuments) == 0 {
		t.Fatal("incomplete v2 vectors")
	}
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			actual := policy.Verdict(c.Connection)
			if c.Disabled {
				if actual.Allow {
					t.Fatal("expected an active block")
				}
				actual = policy.VerdictFor(nil, c.Connection)
			}
			checkDecision(t, actual, c.Expect)
		})
	}
	for _, data := range vectors.InvalidDocuments {
		if _, _, err := ParsePolicyDocument([]byte(data)); err == nil {
			t.Errorf("accepted invalid document %s", data)
		}
	}
	t.Run("migration", func(t *testing.T) { verifyMigration(t, vectors.Migration) })
}

func verifyMigration(t *testing.T, migration migrationVectors) {
	t.Helper()
	document, legacy, err := ParsePolicyDocument(migration.Legacy)
	if err != nil || document.Version != PolicyV1 {
		t.Fatalf("legacy import: %v, %v", document.Version, err)
	}
	backup, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := ParseRules(backup)
	if err != nil || !reflect.DeepEqual(old.Apps, document.Apps) {
		t.Fatalf("old import lost rules: %s (%v)", backup, err)
	}
	restored, rollback, err := ParsePolicyDocument(backup)
	if err != nil || !reflect.DeepEqual(restored, document) {
		t.Fatalf("rollback import lost rules: %s (%v)", backup, err)
	}
	document.Version = PolicyV2
	candidateJSON, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseRules(candidateJSON); err == nil {
		t.Fatal("legacy reader accepted v2 rules")
	}
	imported, candidate, err := ParsePolicyDocument(candidateJSON)
	if err != nil || !reflect.DeepEqual(imported, document) {
		t.Fatalf("candidate import lost rules: %s (%v)", candidateJSON, err)
	}
	_, retained, err := ParsePolicyDocument(migration.Retained)
	if err != nil {
		t.Fatal(err)
	}
	explicitV1, _, err := ParsePolicyDocument([]byte(`{"version":1,"apps":[]}`))
	if err != nil || explicitV1.Version != PolicyV1 {
		t.Fatalf("explicit v1 import: %v, %v", explicitV1.Version, err)
	}
	if len(migration.Cases) == 0 {
		t.Fatal("no migration cases")
	}
	for _, c := range migration.Cases {
		t.Run(c.Name, func(t *testing.T) {
			preview := legacy.Preview(candidate, c.Connection)
			checkDecision(t, preview.Before, c.Legacy)
			checkDecision(t, preview.After, c.Candidate)
			preview = legacy.Preview(retained, c.Connection)
			checkDecision(t, preview.Before, c.Legacy)
			checkDecision(t, preview.After, c.Retained)
			checkDecision(t, rollback.Verdict(c.Connection), c.Legacy)
		})
	}
}

func checkDecision(t *testing.T, actual, expected Decision) {
	t.Helper()
	if !reflect.DeepEqual(actual, expected) {
		got, _ := json.Marshal(actual)
		want, _ := json.Marshal(expected)
		t.Errorf("got %s, want %s", got, want)
	}
}
