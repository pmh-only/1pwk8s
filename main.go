package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/ssh/agent"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	authv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"
)

const usage = `Usage:
  1pwk8s encrypt [--wsl] [--kubeconfig PATH] [--user NAME] [--key SHA256:FINGERPRINT]
  1pwk8s decrypt [--wsl] [--] NAME

Encrypt defaults to the current context's user. In a terminal, it prompts
when multiple kubeconfig users or supported SSH keys are available. Use --user
or --key to skip the corresponding menu. Decrypt prints a Kubernetes
ExecCredential and is called automatically by kubectl. Use --wsl to connect
to the Windows OpenSSH agent from WSL.`

const execAPIVersion = "client.authentication.k8s.io/v1"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command := args[0]
	switch command {
	case "help", "-h", "--help":
		_, err := fmt.Fprintln(stdout, usage)
		return err
	case "encrypt", "decrypt":
	default:
		return fmt.Errorf("unknown command %q\n%s", command, usage)
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	wsl := flags.Bool("wsl", false, "connect to the Windows OpenSSH agent from WSL")
	var file, user, fingerprint string
	if command == "encrypt" {
		flags.StringVar(&file, "kubeconfig", "", "path to the kubeconfig")
		flags.StringVar(&user, "user", "", "kubeconfig user name")
		flags.StringVar(&fingerprint, "key", "", "SSH key fingerprint")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err := fmt.Fprintln(stdout, usage)
			return err
		}
		return fmt.Errorf("%w\n%s", err, usage)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if command == "decrypt" {
		if flags.NArg() != 1 || flags.Arg(0) == "" {
			return errors.New(usage)
		}
		return decryptUser(home, flags.Arg(0), *wsl, stdout)
	}
	if flags.NArg() != 0 {
		return errors.New(usage)
	}

	path, err := kubeconfigPath(home, file)
	if err != nil {
		return err
	}
	destination, err := encryptUser(home, path, user, fingerprint, *wsl)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, destination)
	return err
}

func decryptUser(home, name string, wsl bool, stdout io.Writer) error {
	data, err := os.ReadFile(credentialPath(home, name))
	if err != nil {
		return fmt.Errorf("read encrypted credential: %w", err)
	}
	conn, err := dialAgent(wsl)
	if err != nil {
		return err
	}
	defer conn.Close()

	status, err := openCredential(agent.NewClient(conn), name, data)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(authv1.ExecCredential{
		TypeMeta: metav1.TypeMeta{
			APIVersion: execAPIVersion,
			Kind:       "ExecCredential",
		},
		Status: status,
	})
}
