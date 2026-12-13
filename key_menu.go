package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

func selectKey(keys []*agent.Key) (*agent.Key, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil, errors.New("multiple supported SSH keys are loaded; run ssh-add -l and select one with --key")
	}
	return promptKey(keys, os.Stdin, os.Stderr)
}

func promptKey(keys []*agent.Key, input io.Reader, output io.Writer) (*agent.Key, error) {
	var menu strings.Builder
	fmt.Fprintln(&menu, "Select an SSH key:")
	for index, key := range keys {
		fmt.Fprintf(&menu, "  %d) %s %s %q\n", index+1, key.Type(), ssh.FingerprintSHA256(key), key.Comment)
	}
	if _, err := io.WriteString(output, menu.String()); err != nil {
		return nil, fmt.Errorf("display SSH key menu: %w", err)
	}

	reader := bufio.NewScanner(input)
	for {
		if _, err := fmt.Fprintf(output, "Key [1-%d, q to cancel]: ", len(keys)); err != nil {
			return nil, fmt.Errorf("display SSH key prompt: %w", err)
		}
		if !reader.Scan() {
			break
		}
		choice := strings.TrimSpace(reader.Text())
		if strings.EqualFold(choice, "q") {
			break
		}
		index, err := strconv.Atoi(choice)
		if err == nil && index >= 1 && index <= len(keys) {
			return keys[index-1], nil
		}
		if _, err := fmt.Fprintf(output, "Enter a number from 1 to %d.\n", len(keys)); err != nil {
			return nil, fmt.Errorf("display SSH key prompt: %w", err)
		}
	}
	if err := reader.Err(); err != nil {
		return nil, fmt.Errorf("read SSH key choice: %w", err)
	}
	return nil, errors.New("SSH key selection canceled")
}
