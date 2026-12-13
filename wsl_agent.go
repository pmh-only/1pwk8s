package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
	"unicode/utf16"
)

// Relay raw agent messages between WSL stdio and the Windows service's pipe.
const wslAgentRelay = `
$ErrorActionPreference = 'Stop'
$pipe = [System.IO.Pipes.NamedPipeClientStream]::new(
    '.', 'openssh-ssh-agent',
    [System.IO.Pipes.PipeDirection]::InOut,
    [System.IO.Pipes.PipeOptions]::Asynchronous
)
try {
    $pipe.Connect(5000)
    $requests = [Console]::OpenStandardInput().CopyToAsync($pipe)
    $responses = $pipe.CopyToAsync([Console]::OpenStandardOutput())
    $copies = [System.Threading.Tasks.Task[]]@($requests, $responses)
    $finished = [System.Threading.Tasks.Task]::WhenAny($copies).GetAwaiter().GetResult()
    $finished.GetAwaiter().GetResult()
} catch {
    [Console]::Error.WriteLine("Windows ssh-agent: " + $_.Exception.Message)
    exit 1
} finally {
    $pipe.Dispose()
}
`

type wslAgentConnection struct {
	requests  *os.File
	responses *os.File
	command   *exec.Cmd
}

func dialWSLAgent() (*wslAgentConnection, error) {
	// Use an encoded command so WSL/Windows argument parsing can't alter it.
	var script []byte
	for _, unit := range utf16.Encode([]rune(wslAgentRelay)) {
		script = binary.LittleEndian.AppendUint16(script, unit)
	}
	command := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(script))

	stdin, requests, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create Windows SSH agent relay input: %w", err)
	}
	defer stdin.Close()
	responses, stdout, err := os.Pipe()
	if err != nil {
		requests.Close()
		return nil, fmt.Errorf("create Windows SSH agent relay output: %w", err)
	}
	defer stdout.Close()

	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		requests.Close()
		responses.Close()
		return nil, fmt.Errorf("start Windows SSH agent relay (requires powershell.exe in WSL): %w", err)
	}
	return &wslAgentConnection{requests: requests, responses: responses, command: command}, nil
}

func (c *wslAgentConnection) Read(data []byte) (int, error) {
	return c.responses.Read(data)
}

func (c *wslAgentConnection) Write(data []byte) (int, error) {
	return c.requests.Write(data)
}

func (c *wslAgentConnection) SetDeadline(deadline time.Time) error {
	return errors.Join(c.responses.SetReadDeadline(deadline), c.requests.SetWriteDeadline(deadline))
}

func (c *wslAgentConnection) Close() error {
	err := errors.Join(c.requests.Close(), c.responses.Close())
	_ = c.command.Process.Kill()
	_ = c.command.Wait()
	return err
}
