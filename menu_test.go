package main

import (
	"bufio"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func TestSelectKey(t *testing.T) {
	keys := []*agent.Key{
		{Format: ssh.KeyAlgoED25519, Blob: []byte("first"), Comment: "personal"},
		{Format: ssh.KeyAlgoRSA, Blob: []byte("second"), Comment: "work\nlaptop"},
	}
	var output strings.Builder
	menu := &terminalMenu{input: bufio.NewScanner(strings.NewReader("3\n2\n")), output: &output}
	selected, err := selectKey(keys, menu)
	if err != nil {
		t.Fatal(err)
	}
	if selected != keys[1] {
		t.Fatal("wrong key selected")
	}
	for _, want := range []string{
		`2) ssh-rsa ` + ssh.FingerprintSHA256(keys[1]) + ` "work\nlaptop"`,
		"Enter a number from 1 to 2.",
	} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("menu missing %q", want)
		}
	}
}

func TestSelectKeyCancellation(t *testing.T) {
	keys := []*agent.Key{{Format: ssh.KeyAlgoED25519}, {Format: ssh.KeyAlgoRSA}}
	for _, input := range []string{"q\n", ""} {
		menu := &terminalMenu{input: bufio.NewScanner(strings.NewReader(input)), output: io.Discard}
		selected, err := selectKey(keys, menu)
		if selected != nil || err == nil {
			t.Errorf("expected selection to be canceled for input %q", input)
		}
	}
}

func TestUserAndKeyMenusShareInput(t *testing.T) {
	config := &clientcmdapi.Config{
		CurrentContext: "test",
		Contexts:       map[string]*clientcmdapi.Context{"test": {AuthInfo: "alice"}},
		AuthInfos:      map[string]*clientcmdapi.AuthInfo{"bob": {}, "alice": {}},
	}
	keys := []*agent.Key{{Format: ssh.KeyAlgoED25519}, {Format: ssh.KeyAlgoRSA}}
	var output strings.Builder
	menu := &terminalMenu{input: bufio.NewScanner(strings.NewReader("2\n1\n")), output: &output}
	user, err := kubeconfigUser(config, menu)
	if err != nil {
		t.Fatal(err)
	}
	if user != "bob" {
		t.Fatalf("selected user %q, want bob", user)
	}
	if !strings.Contains(output.String(), `1) "alice" (current context)`) {
		t.Errorf("menu did not mark the current context's user")
	}
	key, err := selectKey(keys, menu)
	if err != nil {
		t.Fatal(err)
	}
	if key != keys[0] {
		t.Fatal("wrong key selected after user selection")
	}
}
