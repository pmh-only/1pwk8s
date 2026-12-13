package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func saveEncryptedUser(configPath string, config []byte, destination string, encrypted []byte) error {
	configDir := filepath.Dir(configPath)
	stagedConfig, err := stageFile(configDir, config)
	if err != nil {
		return fmt.Errorf("stage kubeconfig: %w", err)
	}
	defer os.Remove(stagedConfig)

	credentialDir := filepath.Dir(destination)
	if err := os.MkdirAll(credentialDir, 0o700); err != nil {
		return fmt.Errorf("create credentials directory: %w", err)
	}
	stagedCredential, err := stageFile(credentialDir, encrypted)
	if err != nil {
		return fmt.Errorf("stage encrypted credential: %w", err)
	}
	defer os.Remove(stagedCredential)

	// Publish the complete credential without overwriting another user's file.
	if err := os.Link(stagedCredential, destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("encrypted credential %q already exists", destination)
		}
		return fmt.Errorf("publish encrypted credential: %w", err)
	}
	// Make the credential durable before installing a config that requires it.
	// Sync the parents as well in case .kube or credentials was just created.
	kubeDir := filepath.Dir(credentialDir)
	for _, dir := range []string{credentialDir, kubeDir, filepath.Dir(kubeDir)} {
		if err := syncDirectory(dir); err != nil {
			return errors.Join(fmt.Errorf("sync directory %q: %w", dir, err), os.Remove(destination))
		}
	}
	if err := os.Rename(stagedConfig, configPath); err != nil {
		return errors.Join(fmt.Errorf("replace kubeconfig: %w", err), os.Remove(destination))
	}
	if err := syncDirectory(configDir); err != nil {
		return fmt.Errorf("kubeconfig updated, but could not sync its directory: %w", err)
	}
	return nil
}

func stageFile(dir string, data []byte) (string, error) {
	file, err := os.CreateTemp(dir, ".1pwk8s-*")
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
