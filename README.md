# Restricted UDM certificate delivery

The renewal key logs in as root but can perform only `install-cert`. It cannot run arbitrary Ansible modules, shell commands, SCP/SFTP, forwarding or PTYs. A separate administrative key installs and maintains the wrapper. Do not use an administrator's key as the renewal key.

## Administrative setup

Run `playbooks/udm-certpush-setup.yml` explicitly, through the existing administrative SSH identity. It needs system `/usr/bin/python3`, `/usr/bin/openssl`, `/bin/systemctl`, and `/usr/sbin/sshd`; no device virtualenv or Python packages are needed.

Supply a JSON/YAML extra-vars file with:

- `hostlist`: the actual inventory host to configure.
- `udm_certpush_hostname`: the certificate hostname accepted by that device (defaults to `subdomain`, then the inventory hostname).
- `udm_certpush_public_key`: the dedicated renewal public key, as one OpenSSH public-key line.
- `udm_certpush_admin_public_key`: a different public key already authorized for administration.

For example, from the Ansible repository:

```bash
ansible-playbook -i hosts --private-key "$HOME/.ssh/id_admin" \
  -e @udm-certpush-setup.json playbooks/udm-certpush-setup.yml
```

The administrative connection must authenticate as root. Setup checks trusted paths and the standard SSH key sources before installing `/data/certpush/install-cert` (root:root 0700) and its root-owned `hostname` file. Nonstandard `AuthorizedKeysFile` or `AuthorizedKeysCommand` configurations require review instead of an assumed restriction.

It removes all occurrences of the push key from `/root/.ssh/authorized_keys` and an existing `/root/.ssh/authorized_keys2`, preserving other key lines. Exactly one entry is added to the primary file:

```text
restrict,command="/data/certpush/install-cert" ssh-ed25519 <renewal-public-key> <comment>
```

Changed authorization files are backed up in `/data/certpush/authorized_keys.backup` and `authorized_keys2.backup`; active files are mode 0600. Repeating setup is a no-op. The wrapper cannot update itself or its authorization. Do not re-add an unrestricted duplicate of the renewal key.

Setup is an explicit live SSH authorization change, but does not install certificates or restart UniFi. Test both identities before closing an existing administrative session. Persistence of the wrapper, configuration and authorization across UDM reboots/firmware upgrades must be checked separately; storing them under `/data` does not establish that guarantee.

## Renewal from the controller/container

`playbooks/ubiquti-configure-certs.yml` gathers no remote facts. The role reads Vault KV v2 on the controller at `certs/<vault_cert_algo>/<subdomain>` (default algorithm `rsa2048`), with TLS verification enabled. It sends the certificate and private key as JSON on SSH stdin, with Ansible logging suppressed. The device never receives Vault credentials or needs a route/DNS access to Vault.

Controller variables:

- `vault_address`, `vault_cert_user` (default `letsencrypt`), `vault_cert_password`, and `subdomain`.
- `cert_mgmt_venv_path`: controller Python environment; defaults to `VENV_PATH`, then the repository `.venv`.
- `udm_certpush_private_key_file`: dedicated private-key path; defaults to `ANSIBLE_PRIVATE_KEY_FILE` and must not be empty. SSH uses only this identity, not the administrator's agent.
- `udm_certpush_host_key_checking`: strict (`true`) by default regardless of any controller-wide `ANSIBLE_HOST_KEY_CHECKING` setting; only an explicit role-variable override disables it (intended for test fixtures). With checking enabled, provision the device host key in the controller's known_hosts first. Prefer checking enabled; disabling Vault TLS validation is not supported.
- Device address/port come from its existing inventory host variables. The SSH user is explicitly root.

`update_udm.sh` remains the orchestrator. `SUBDOMAINS_UDM_EXCLUDE` still controls production participation; deploying source does not require enabling an unprovisioned site. Bootstrap and test each real inventory device before removing its exclusion.

## Installer protocol and safety

The original SSH command must equal `install-cert` exactly. Stdin must be a JSON object with exactly two nonempty strings: `certificate` (PEM leaf and intermediates) and `private_key` (unencrypted PEM key). The total payload is limited to 256 KiB and input reading to 30 seconds. Duplicate/unknown fields, extra arguments and alternate operations are rejected. Output is a small `{"changed": true}` or `{"changed": false}` JSON object; errors never echo payload or key material.

The installer uses system trust to verify the chain, server purpose, validity and configured hostname, then checks private-key mathematical consistency and the private/public key match. It serializes rotations with a nonblocking lock. It accepts no destinations, trust roots, hostname overrides or service names from the client. Root-owned path checks reject writable directories, symlinks, special files and hard-linked targets.

Only these four fixed files under `/data/unifi-core/config` are installed: `unifi-core.crt`, `unifi-core-direct.crt`, `unifi-core.key`, and `unifi-core-direct.key`. Installation retains the existing root ownership and 0644 file policy. Prior files go to the same names in `backup/`. All replacement, backup and rollback copies are staged and fsynced on the destination filesystem before changing any live file. Installation and rollback then use per-file renames without creating fresh recovery files; this is **not** an atomic four-file transaction.

Unchanged contents do not restart UniFi. Changed contents restart only `unifi-core`. Both paths require systemd active status and a local TLS handshake on 127.0.0.1:443 using the pinned hostname, system trust and exact expected leaf certificate. The readiness retry budget is 60 seconds, with bounded individual probes and subprocesses. Failure restores the previous file set and attempts a recovery restart, checking the previous file's certificate the same way; failed rotation always returns nonzero, even when rollback succeeds. An unavailable or expired previous certificate cannot be reported as healthy recovery. Incomplete recovery is reported distinctly. SIGKILL, power loss, firmware persistence and uninterrupted TLS availability during rotation are not guaranteed by exception rollback.

## Local verification

These commands run from the **Overlord checkout** that contains this role as a submodule (`private-smart-home-ansible`); the controller `Containerfile`, the playbooks and the inventory harness referenced below live there, not in this repository. Build the controller image from `overlord/internal_cert_management/Containerfile`, selecting the appropriate `LEGO_ARCH` for the build machine. Run the behavior tests as root only in a disposable Linux container:

```bash
podman run --rm -v "$PWD:/role:ro" -w /role "$CONTROLLER_IMAGE" \
  python3 -m unittest discover -s tests -v
CONTROLLER_IMAGE="$CONTROLLER_IMAGE" bash tests/test-ssh-delivery.sh
```

The integration test uses generated identities/certificates, an isolated TLS-enabled Vault and disposable SSH endpoint. Only `systemctl` is substituted for the appliance service boundary; an actual OpenSSL TLS listener checks which certificate is served. It exercises admin bootstrap and repeats, duplicate removal from both SSH authorization files, denied shell/PTY/forwarding/file-transfer commands and actual SFTP subsystem access, controller-only Vault access without device hvac/virtualenv, rotation, no-op repeats, restart-failure rollback, served certificate identity, Vault hostname validation and missing-secret failure propagation. Installer tests also cover corrupt private parameters, active-but-unavailable/wrong TLS, and rollback while new file allocations fail. It never reads production inventory or credentials.
