# 1pwk8s

1pwk8s moves a kubeconfig user's credentials to `~/.kube/credentials/<name>.enc`
and configures `kubectl` to decrypt them on demand using a key loaded in
`ssh-agent`.

## Demo
[demo.webm](https://github.com/user-attachments/assets/cdaa417b-46dc-46fb-a6a5-4e152fa4bc0a)

## Install

Download a prebuilt binary for Linux or macOS (amd64 or arm64) from
[GitHub Releases](https://github.com/pmh-only/1pwk8s/releases), then extract it
and place `1pwk8s` on your `PATH`. Each push to `main` publishes a release
tagged with the commit SHA.

With Go 1.26+ on a Unix system:

```sh
go install github.com/pmh-only/1pwk8s@latest
```

Add your Go bin directory to `PATH`: `$GOBIN` if set, or `$(go env GOPATH)/bin`
by default. From a local checkout, you can install with `go install .`.
`go get` manages module dependencies; `go install` installs executables.

## Use

With `SSH_AUTH_SOCK` set and an Ed25519 or RSA key loaded in your agent:

```sh
1pwk8s encrypt
kubectl get namespaces
```

`encrypt` reads `$KUBECONFIG` (if it names a single file) or `~/.kube/config`.
Use `--kubeconfig` to choose a file. Without `--user`, `encrypt` offers a user
menu in a terminal if the file has multiple users, and otherwise defaults to the
current context's user. Pass `--user NAME` to choose directly.

When multiple supported SSH keys are loaded and `--key` is omitted, the key
menu shows each key's type, fingerprint, and comment. In either menu, enter a
number to select an entry or `q` to cancel. For scripts, use `ssh-add -l` to find
the fingerprint and pass it as `--key SHA256:...`.

The command rewrites the selected user as an exec plugin and records the
binary's absolute path. The encrypted file is tied to the chosen key and is
never overwritten. User names are escaped as needed to form a single filename.
For manual decryption, run `1pwk8s decrypt NAME`. This
prints a plaintext Kubernetes `ExecCredential` JSON object to stdout; normal
`kubectl` use reads it through a pipe.

### Windows SSH agent from WSL

With WSL interoperability enabled and `powershell.exe` available on `PATH`,
run the Windows OpenSSH Authentication Agent (`ssh-agent.exe`) and load an
Ed25519 or RSA key into it with `ssh-add.exe`. Use `ssh-add.exe -l` from WSL to
check the Windows agent's keys.

```sh
1pwk8s encrypt --wsl
1pwk8s decrypt --wsl NAME
```

`encrypt --wsl` records the mode in the kubeconfig exec entry so `kubectl`
can also use the Windows agent for automatic decryption.

## Supported credentials

- Inline bearer tokens.
- Client certificate and key pairs, embedded in kubeconfig or referenced by
  file paths. File-backed pairs are snapshotted; the original PEM files remain
  in place.

`tokenFile`, username/password, auth-provider, and existing exec entries are
rejected. Other users and contexts are preserved when kubeconfig is reserialized.

Each file uses AES-256-GCM with a key derived from an SSH-agent signature of a
random, application-specific challenge. The SSH private key stays in the
agent, and the signature is never saved. Decryption requires access to an agent
holding the same key.
