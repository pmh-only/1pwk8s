package main

import (
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestPromptKey(t *testing.T) {
	keys := []*agent.Key{
		{Format: ssh.KeyAlgoED25519, Blob: []byte("first"), Comment: "personal"},
		{Format: ssh.KeyAlgoRSA, Blob: []byte("second"), Comment: "work\nlaptop"},
	}
	var output strings.Builder
	selected, err := promptKey(keys, strings.NewReader("3\n2\n"), &output)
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

func TestPromptKeyCancellation(t *testing.T) {
	keys := []*agent.Key{{Format: ssh.KeyAlgoED25519}, {Format: ssh.KeyAlgoRSA}}
	for _, input := range []string{"q\n", ""} {
		selected, err := promptKey(keys, strings.NewReader(input), io.Discard)
		if selected != nil || err == nil {
			t.Errorf("expected selection to be canceled for input %q", input)
		}
	}
}
