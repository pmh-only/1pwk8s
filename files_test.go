package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveEncryptedUserDoesNotOverwriteCredential(t *testing.T) {
	home := t.TempDir()
	configPath := filepath.Join(home, "config")
	destination := credentialPath(home, "alice")
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("existing credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("original kubeconfig"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := saveEncryptedUser(configPath, []byte("new config"), destination, []byte("new credential")); err == nil {
		t.Fatal("reused an existing credential path")
	}
	for path, want := range map[string]string{
		configPath:  "original kubeconfig",
		destination: "existing credential",
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s changed after a credential collision", path)
		}
	}
}

func TestSaveEncryptedUserRollsBackIfConfigCannotBeReplaced(t *testing.T) {
	home := t.TempDir()
	configPath := filepath.Join(home, "directory-instead-of-kubeconfig")
	if err := os.Mkdir(configPath, 0o700); err != nil {
		t.Fatal(err)
	}
	destination := credentialPath(home, "alice")
	if err := saveEncryptedUser(configPath, []byte("new config"), destination, []byte("new credential")); err == nil {
		t.Fatal("replaced a directory with a kubeconfig")
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credential was not rolled back: stat returned %v", err)
	}
}
