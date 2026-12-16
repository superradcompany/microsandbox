package ffi

import "testing"

func TestRequiresNetworkSecretPlaceholderHosts(t *testing.T) {
	if requiresNetworkSecretPlaceholderHosts(nil) {
		t.Fatal("nil network must not require the marker")
	}
	if requiresNetworkSecretPlaceholderHosts(&NetworkOptions{}) {
		t.Fatal("empty hosts must not require the marker")
	}
	if requiresNetworkSecretPlaceholderHosts(&NetworkOptions{AllowSecretPlaceholdersFor: []string{}}) {
		t.Fatal("empty non-nil hosts must not require the marker")
	}
	if !requiresNetworkSecretPlaceholderHosts(&NetworkOptions{
		AllowSecretPlaceholdersFor: []string{"api.anthropic.com"},
	}) {
		t.Fatal("non-empty hosts must require the marker")
	}
}
