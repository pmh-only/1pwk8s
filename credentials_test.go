package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"golang.org/x/crypto/ssh/agent"
	authv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"
)

func TestCredentialAuthentication(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := agent.NewKeyring().(agent.ExtendedAgent)
	if err := client.Add(agent.AddedKey{PrivateKey: privateKey}); err != nil {
		t.Fatal(err)
	}
	key, err := findKey(client, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	status := &authv1.ExecCredentialStatus{Token: "example-token"}
	data, err := sealCredential(client, key, "alice", status)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openCredential(client, "alice", data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Token != status.Token {
		t.Fatal("decrypted token differs from original")
	}
	if _, err := openCredential(client, "bob", data); err == nil {
		t.Fatal("decrypted a credential under a different user name")
	}

	var modified envelope
	if err := json.Unmarshal(data, &modified); err != nil {
		t.Fatal(err)
	}
	modified.Ciphertext[len(modified.Ciphertext)-1] ^= 1
	tampered, err := json.Marshal(modified)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openCredential(client, "alice", tampered); err == nil {
		t.Fatal("decrypted a modified ciphertext")
	}

	if err := client.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	if _, err := openCredential(client, "alice", data); err == nil {
		t.Fatal("decrypted a credential without its SSH key")
	}
}
