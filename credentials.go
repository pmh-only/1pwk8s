package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	authv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"
)

const (
	envelopeVersion = 1
	saltSize        = 32
	// The prefix separates these signatures from SSH authentication and SSHSIG.
	signingDomain = "\xff1pwk8s credential key v1\x00"
)

type envelope struct {
	Version     int    `json:"version"`
	Fingerprint string `json:"fingerprint"`
	Salt        []byte `json:"salt"`
	Ciphertext  []byte `json:"ciphertext"`
}

func credentialPath(home, name string) string {
	filename := url.PathEscape(name)
	if len(filename)+len(".enc") > 255 {
		// A literal percent sign is always escaped, so this prefix is reserved.
		filename = fmt.Sprintf("%%sha256-%x", sha256.Sum256([]byte(name)))
	}
	return filepath.Join(home, ".kube", "credentials", filename+".enc")
}

func dialAgent() (net.Conn, error) {
	socket := os.Getenv("SSH_AUTH_SOCK")
	if socket == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set; start ssh-agent and load an SSH key")
	}
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect to ssh-agent: %w", err)
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("set ssh-agent timeout: %w", err)
	}
	return conn, nil
}

func findKey(client agent.ExtendedAgent, fingerprint string) (*agent.Key, error) {
	keys, err := client.List()
	if err != nil {
		return nil, fmt.Errorf("list ssh-agent keys: %w", err)
	}
	var selected *agent.Key
	for _, key := range keys {
		if fingerprint != "" && ssh.FingerprintSHA256(key) != fingerprint {
			continue
		}
		if key.Type() != ssh.KeyAlgoED25519 && key.Type() != ssh.KeyAlgoRSA {
			if fingerprint != "" {
				return nil, fmt.Errorf("SSH key type %q is unsupported; use an Ed25519 or RSA key", key.Type())
			}
			continue
		}
		if fingerprint != "" {
			return key, nil
		}
		if selected != nil {
			return nil, errors.New("multiple supported SSH keys are loaded; run ssh-add -l and select one with --key")
		}
		selected = key
	}
	if selected != nil {
		return selected, nil
	}
	if fingerprint != "" {
		return nil, fmt.Errorf("SSH key %s is not loaded in ssh-agent", fingerprint)
	}
	return nil, errors.New("no supported SSH keys are loaded; add an Ed25519 or RSA key with ssh-add")
}

func credentialCipher(client agent.ExtendedAgent, key *agent.Key, salt []byte) (cipher.AEAD, error) {
	challenge := append([]byte(signingDomain), salt...)
	var flags agent.SignatureFlags
	format := ssh.KeyAlgoED25519
	if key.Type() == ssh.KeyAlgoRSA {
		flags = agent.SignatureFlagRsaSha256
		format = ssh.KeyAlgoRSASHA256
	}

	signature, err := client.SignWithFlags(key, challenge, flags)
	if err != nil {
		return nil, fmt.Errorf("sign credential challenge with %s: %w", ssh.FingerprintSHA256(key), err)
	}
	if signature.Format != format {
		return nil, fmt.Errorf("ssh-agent returned signature format %q, expected %q", signature.Format, format)
	}
	defer clear(signature.Blob)
	if err := key.Verify(challenge, signature); err != nil {
		return nil, fmt.Errorf("verify ssh-agent signature: %w", err)
	}
	secret := signature.Blob
	if key.Type() == ssh.KeyAlgoRSA {
		// Agents can encode the same RSA signature with different zero padding.
		secret = bytes.TrimLeft(secret, "\x00")
	}
	aesKey, err := hkdf.Key(sha256.New, secret, salt, "1pwk8s AES-256-GCM v1", 32)
	if err != nil {
		return nil, err
	}
	defer clear(aesKey)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealCredential(client agent.ExtendedAgent, name, fingerprint string, status *authv1.ExecCredentialStatus) ([]byte, error) {
	key, err := findKey(client, fingerprint)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	aead, err := credentialCipher(client, key, salt)
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(status)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)
	return json.Marshal(envelope{
		Version:     envelopeVersion,
		Fingerprint: ssh.FingerprintSHA256(key),
		Salt:        salt,
		Ciphertext:  aead.Seal(nil, nil, plaintext, []byte(name)),
	})
}

func openCredential(client agent.ExtendedAgent, name string, data []byte) (*authv1.ExecCredentialStatus, error) {
	var stored envelope
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, errors.New("invalid encrypted credential format")
	}
	if stored.Version != envelopeVersion {
		return nil, fmt.Errorf("unsupported encrypted credential version %d", stored.Version)
	}
	if stored.Fingerprint == "" || len(stored.Salt) != saltSize {
		return nil, errors.New("invalid encrypted credential header")
	}
	key, err := findKey(client, stored.Fingerprint)
	if err != nil {
		return nil, err
	}
	aead, err := credentialCipher(client, key, stored.Salt)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, stored.Ciphertext, []byte(name))
	if err != nil {
		return nil, errors.New("encrypted credential failed authentication")
	}
	defer clear(plaintext)
	var status authv1.ExecCredentialStatus
	if err := json.Unmarshal(plaintext, &status); err != nil {
		return nil, errors.New("invalid decrypted credential format")
	}
	return &status, nil
}
