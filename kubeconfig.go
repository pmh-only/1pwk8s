package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/crypto/ssh/agent"
	authv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func kubeconfigPath(home, explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	var path string
	for _, entry := range filepath.SplitList(os.Getenv("KUBECONFIG")) {
		if entry == "" || entry == path {
			continue
		}
		if path != "" {
			return "", errors.New("KUBECONFIG lists multiple files; select one with --kubeconfig")
		}
		path = entry
	}
	if path == "" {
		path = filepath.Join(home, ".kube", "config")
	}
	return filepath.Abs(path)
}

func encryptUser(home, configPath, name, fingerprint string, wsl bool) (string, error) {
	// Update the target so that an existing kubeconfig symlink stays in place.
	target, err := filepath.EvalSymlinks(configPath)
	if err != nil {
		return "", fmt.Errorf("resolve kubeconfig: %w", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", fmt.Errorf("stat kubeconfig: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("kubeconfig %q is not a regular file", configPath)
	}

	original, err := os.ReadFile(target)
	if err != nil {
		return "", fmt.Errorf("read kubeconfig: %w", err)
	}
	defer clear(original)
	config, err := clientcmd.Load(original)
	if err != nil {
		// Some parse errors include portions of the input containing credentials.
		return "", fmt.Errorf("could not parse kubeconfig %q", configPath)
	}
	menu := newTerminalMenu()
	if name == "" {
		name, err = kubeconfigUser(config, menu)
		if err != nil {
			return "", err
		}
	}
	user := config.AuthInfos[name]
	if user == nil {
		return "", fmt.Errorf("user %q was not found in %q", name, configPath)
	}
	status, err := extractCredentials(user, filepath.Dir(configPath))
	if err != nil {
		return "", fmt.Errorf("user %q: %w", name, err)
	}
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find 1pwk8s executable: %w", err)
	}
	user.Token = ""
	user.ClientCertificate = ""
	user.ClientCertificateData = nil
	user.ClientKey = ""
	user.ClientKeyData = nil
	args := []string{"decrypt"}
	if wsl {
		args = append(args, "--wsl")
	}
	user.Exec = &clientcmdapi.ExecConfig{
		APIVersion:      execAPIVersion,
		Command:         executable,
		Args:            append(args, "--", name),
		InteractiveMode: clientcmdapi.NeverExecInteractiveMode,
	}
	updated, err := clientcmd.Write(*config)
	if err != nil {
		return "", fmt.Errorf("could not encode kubeconfig %q", configPath)
	}
	defer clear(updated)

	conn, err := dialAgent(wsl)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	client := agent.NewClient(conn)
	key, err := findKey(client, fingerprint, menu)
	if err != nil {
		return "", err
	}
	// Give the signing request its own timeout after the key selection.
	if err := setAgentDeadline(conn); err != nil {
		return "", err
	}
	encrypted, err := sealCredential(client, key, name, status)
	if err != nil {
		return "", err
	}

	// Use the same lock filename convention as kubectl config.
	lock, err := os.OpenFile(target+".lock", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("lock kubeconfig: %w", err)
	}
	defer os.Remove(lock.Name())
	if err := lock.Close(); err != nil {
		return "", fmt.Errorf("close kubeconfig lock: %w", err)
	}
	// An editor may have changed the kubeconfig while the agent was signing.
	current, err := os.ReadFile(configPath)
	if err != nil {
		return "", fmt.Errorf("re-read kubeconfig: %w", err)
	}
	defer clear(current)
	if !bytes.Equal(original, current) {
		return "", errors.New("kubeconfig changed during encryption; retry")
	}
	destination := credentialPath(home, name)
	if err := saveEncryptedUser(target, updated, destination, encrypted); err != nil {
		return "", err
	}
	return destination, nil
}

func kubeconfigUser(config *clientcmdapi.Config, menu *terminalMenu) (string, error) {
	var currentUser string
	if context := config.Contexts[config.CurrentContext]; context != nil {
		currentUser = context.AuthInfo
	}
	if menu != nil {
		names := make([]string, 0, len(config.AuthInfos))
		for name, user := range config.AuthInfos {
			if name != "" && user != nil {
				names = append(names, name)
			}
		}
		if len(names) > 1 {
			sort.Strings(names)
			options := make([]string, len(names))
			for index, name := range names {
				options[index] = fmt.Sprintf("%q", name)
				if name == currentUser {
					options[index] += " (current context)"
				}
			}
			choice, err := menu.choose("Select a kubeconfig user:", options)
			if err != nil {
				return "", fmt.Errorf("kubeconfig user: %w", err)
			}
			return names[choice], nil
		}
	}
	if currentUser == "" {
		return "", errors.New("the current context has no user; select one with --user")
	}
	return currentUser, nil
}

func extractCredentials(user *clientcmdapi.AuthInfo, configDir string) (*authv1.ExecCredentialStatus, error) {
	if user.Exec != nil || user.AuthProvider != nil {
		return nil, errors.New("already uses an exec plugin or auth-provider")
	}
	if user.Username != "" || user.Password != "" {
		return nil, errors.New("username/password credentials are unsupported by exec plugins")
	}
	if user.TokenFile != "" {
		return nil, errors.New("tokenFile credentials can rotate; only inline bearer tokens are supported")
	}
	certificate, err := credentialData(configDir, user.ClientCertificate, user.ClientCertificateData)
	if err != nil {
		return nil, fmt.Errorf("read client certificate: %w", err)
	}
	key, err := credentialData(configDir, user.ClientKey, user.ClientKeyData)
	if err != nil {
		return nil, fmt.Errorf("read client key: %w", err)
	}
	if user.ClientCertificate != "" || user.ClientKey != "" || len(certificate) != 0 || len(key) != 0 {
		if _, err := tls.X509KeyPair(certificate, key); err != nil {
			return nil, fmt.Errorf("invalid client certificate/key pair: %w", err)
		}
	}
	if user.Token == "" && len(key) == 0 {
		return nil, errors.New("no inline bearer token or client certificate/key pair")
	}
	return &authv1.ExecCredentialStatus{
		Token:                 user.Token,
		ClientCertificateData: string(certificate),
		ClientKeyData:         string(key),
	}, nil
}

func credentialData(configDir, file string, data []byte) ([]byte, error) {
	if len(data) != 0 || file == "" {
		return data, nil
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(configDir, file)
	}
	return os.ReadFile(file)
}
