package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

type terminalMenu struct {
	input  *bufio.Scanner
	output io.Writer
}

func newTerminalMenu() *terminalMenu {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil
	}
	return &terminalMenu{input: bufio.NewScanner(os.Stdin), output: os.Stderr}
}

func (m *terminalMenu) choose(title string, options []string) (int, error) {
	var menu strings.Builder
	fmt.Fprintln(&menu, title)
	for index, option := range options {
		fmt.Fprintf(&menu, "  %d) %s\n", index+1, option)
	}
	if _, err := io.WriteString(m.output, menu.String()); err != nil {
		return 0, fmt.Errorf("display selection menu: %w", err)
	}

	for {
		if _, err := fmt.Fprintf(m.output, "Choice [1-%d, q to cancel]: ", len(options)); err != nil {
			return 0, fmt.Errorf("display selection prompt: %w", err)
		}
		if !m.input.Scan() {
			break
		}
		choice := strings.TrimSpace(m.input.Text())
		if strings.EqualFold(choice, "q") {
			break
		}
		index, err := strconv.Atoi(choice)
		if err == nil && index >= 1 && index <= len(options) {
			return index - 1, nil
		}
		if _, err := fmt.Fprintf(m.output, "Enter a number from 1 to %d.\n", len(options)); err != nil {
			return 0, fmt.Errorf("display selection prompt: %w", err)
		}
	}
	if err := m.input.Err(); err != nil {
		return 0, fmt.Errorf("read selection: %w", err)
	}
	return 0, errors.New("selection canceled")
}
