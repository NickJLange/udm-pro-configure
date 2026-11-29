#!/bin/bash
# Isolated integration: real SSH authorization, real Vault and controller Ansible.
# Only the appliance's systemctl is substituted; no production config is read.
set -euo pipefail
: "${CONTROLLER_IMAGE:?Build overlord/internal_cert_management/Containerfile and set CONTROLLER_IMAGE}"
ROLE=$(cd "$(dirname "$0")/.." && pwd)
ANSIBLE_REPO=$(cd "$ROLE/../.." && pwd)
WORK=$(mktemp -d)
NAME="udm-restricted-$$"
NET="$NAME-net"; DEVNET="$NAME-dev"; ENDPOINT="$NAME-device"; VAULT="$NAME-vault"; CONTROLLER="$NAME-controller"
IMAGE="localhost/$NAME-device"
cleanup() {
    podman rm -f "$CONTROLLER" "$ENDPOINT" "$VAULT" >/dev/null 2>&1 || true
    podman network rm "$NET" "$DEVNET" >/dev/null 2>&1 || true
    podman image rm "$IMAGE" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
for key in admin push; do ssh-keygen -q -t ed25519 -N '' -f "$WORK/$key"; done
python3 - "$WORK" <<'PY'
import json,sys
from pathlib import Path
work=Path(sys.argv[1])
(work/'keys.json').write_text(json.dumps({
    'udm_certpush_public_key':(work/'push.pub').read_text().strip(),
    'udm_certpush_admin_public_key':(work/'admin.pub').read_text().strip()}))
PY
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" -out "$WORK/ca.crt" \
    -days 2 -subj /CN=Test-CA -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash' >/dev/null 2>&1
for version in v1 v2; do
    openssl req -new -newkey rsa:2048 -nodes -keyout "$WORK/$version.key" -out "$WORK/$version.csr" \
        -subj /CN=udm.east.example.test >/dev/null 2>&1
    printf 'subjectAltName=DNS:udm.east.example.test\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' > "$WORK/extensions"
    openssl x509 -req -in "$WORK/$version.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
        -CAcreateserial -out "$WORK/$version.crt" -days 1 -extfile "$WORK/extensions" >/dev/null 2>&1
done
cat > "$WORK/Containerfile" <<'EOF'
ARG CONTROLLER_IMAGE
FROM ${CONTROLLER_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server python3 \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /root/.ssh /data/unifi-core/config \
 && chmod 0700 /root/.ssh && ssh-keygen -A
COPY admin.pub /root/.ssh/authorized_keys
# Include two unrestricted push authorizations to test their removal in bootstrap.
COPY push.pub /tmp/push.pub
RUN cat /tmp/push.pub /tmp/push.pub >> /root/.ssh/authorized_keys \
 && cp /tmp/push.pub /root/.ssh/authorized_keys2 && chmod 0600 /root/.ssh/authorized_keys*
COPY ca.crt /usr/local/share/ca-certificates/udm-test.crt
RUN update-ca-certificates
COPY systemctl /bin/systemctl
# Match the UDM's existing vendor permissions; setup must not normalize /usr.
RUN chmod 0755 /bin/systemctl && chmod 0775 /usr
CMD ["/usr/sbin/sshd", "-D", "-e"]
EOF
cat > "$WORK/systemctl" <<'EOF'
#!/bin/sh
set -eu
case "$*" in
 'restart unifi-core')
   echo restart >> /data/restarts
   if test -f /data/fail-next; then rm /data/fail-next; exit 1; fi
   if test -f /data/tls.pid; then kill "$(cat /data/tls.pid)" 2>/dev/null || true; fi
   openssl s_server -accept 443 -cert /data/unifi-core/config/unifi-core.crt \
     -key /data/unifi-core/config/unifi-core.key -www >/data/tls.log 2>&1 </dev/null &
   echo $! > /data/tls.pid ;;
 'is-active --quiet unifi-core') test -f /data/tls.pid && kill -0 "$(cat /data/tls.pid)" ;;
 *) exit 99 ;;
esac
EOF
podman build -q --build-arg "CONTROLLER_IMAGE=$CONTROLLER_IMAGE" -t "$IMAGE" "$WORK"
podman network create "$NET" >/dev/null
# The device is alone on an internal DEVNET: it cannot reach Vault even by a
# wrong name or a raw IP.
podman network create --internal "$DEVNET" >/dev/null
podman run -d --name "$ENDPOINT" --network "$DEVNET" --network-alias device "$IMAGE" >/dev/null
podman run -d --name "$VAULT" --network "$NET" --network-alias vault --network-alias vault-wrong \
    -e VAULT_DEV_ROOT_TOKEN_ID=test-only-token -e VAULT_ADDR=https://127.0.0.1:8200 \
    -e VAULT_CACERT=/tmp/vault-ca.pem -e VAULT_TOKEN=test-only-token \
    -v "$WORK:/fixtures:ro" docker.io/hashicorp/vault:1.15.6 \
    server -dev -dev-tls -dev-tls-san=vault -dev-tls-cert-dir=/tmp \
    -dev-listen-address=0.0.0.0:8200 >/dev/null
for attempt in $(seq 1 30); do
    if podman exec "$VAULT" vault status >/dev/null 2>&1; then break; fi
    sleep 1
done
podman exec "$VAULT" vault secrets enable -path=certs kv-v2 >/dev/null
podman exec "$VAULT" vault auth enable userpass >/dev/null
printf 'path "certs/data/*" { capabilities = ["read"] }\n' | podman exec -i "$VAULT" vault policy write reader - >/dev/null
podman exec "$VAULT" vault write auth/userpass/users/reader password=fixture-only-password policies=reader >/dev/null
cat > "$WORK/inventory" <<'EOF'
[udm]
udm.east.example.test ansible_host=device ansible_user=root
EOF
cat > "$WORK/vars.yml" <<'EOF'
hostlist: udm.east.example.test
subdomain: udm.east.example.test
vault_address: https://vault:8200
vault_cert_user: reader
vault_cert_password: fixture-only-password
cert_mgmt_venv_path: /usr/local
# Explicit fixture-only opt-out; the role default is strict checking, which a
# later pass exercises with a provisioned device host key.
udm_certpush_host_key_checking: false
EOF
podman cp "$VAULT:/tmp/vault-ca.pem" "$WORK/vault-ca.crt"
printf '[defaults]\nhost_key_checking=False\n' > "$WORK/ansible.cfg"
podman run -d --name "$CONTROLLER" --network "$NET,$DEVNET" \
    -e ANSIBLE_CONFIG=/fixtures/ansible.cfg -e ANSIBLE_ROLES_PATH=/ansible/roles \
    -e ANSIBLE_HOST_KEY_CHECKING=False -e ANSIBLE_PRIVATE_KEY_FILE=/root/push \
    -e REQUESTS_CA_BUNDLE=/fixtures/vault-ca.crt \
    -v "$ANSIBLE_REPO:/ansible:ro" -v "$ROLE:/ansible/roles/udm-pro-configure:ro" \
    -v "$WORK:/fixtures:ro" -w /ansible "$CONTROLLER_IMAGE" sleep infinity >/dev/null
podman exec "$CONTROLLER" sh -c 'cp /fixtures/admin /root/admin; cp /fixtures/push /root/push; chmod 0600 /root/admin /root/push'
# The endpoint cannot contact Vault and has no /root/venv. Only the controller may read secrets.
podman exec "$ENDPOINT" sh -c 'echo "127.0.0.1 vault" >> /etc/hosts; test ! -e /root/venv/bin/python3'
podman exec "$ENDPOINT" /usr/bin/python3 -I -c 'import importlib.util; assert importlib.util.find_spec("hvac") is None'
# Prove the isolation: only the controller can connect to Vault, even by raw IP.
VAULT_IP=$(podman inspect -f "{{ (index .NetworkSettings.Networks \"$NET\").IPAddress }}" "$VAULT")
podman exec "$CONTROLLER" python3 -c "import socket; socket.create_connection(('$VAULT_IP', 8200), timeout=5).close()"
if podman exec "$ENDPOINT" timeout 5 bash -c "exec 3<>/dev/tcp/$VAULT_IP/8200" 2>/dev/null; then
    echo 'FAIL: endpoint can reach Vault' >&2
    exit 1
fi
setup() {
    podman exec "$CONTROLLER" ansible-playbook -i /fixtures/inventory --private-key /root/admin \
        -e @/fixtures/vars.yml -e @/fixtures/keys.json \
        /ansible/playbooks/udm-certpush-setup.yml
}
push() {
    podman exec "$CONTROLLER" ansible-playbook -i /fixtures/inventory \
        -e @/fixtures/vars.yml /ansible/playbooks/ubiquti-configure-certs.yml "$@"
}
seed() {
    podman exec "$VAULT" vault kv put certs/rsa2048/udm.east.example.test \
        "crt=@/fixtures/$1.crt" "key=@/fixtures/$1.key" >/dev/null
}
check_files() {
    for name in unifi-core unifi-core-direct; do
        for ext in crt key; do
            podman exec "$ENDPOINT" cat "/data/unifi-core/config/$name.$ext" > "$WORK/actual"
            cmp "$WORK/$1.$ext" "$WORK/actual"
        done
    done
}
setup
# authorized_keys2 loses its unrestricted push entry; its backup keeps it.
PUSH_BLOB=$(cut -d' ' -f2 "$WORK/push.pub")
if podman exec "$ENDPOINT" grep -F "$PUSH_BLOB" /root/.ssh/authorized_keys2 >/dev/null 2>&1; then
    echo 'FAIL: push key still authorized in authorized_keys2' >&2
    exit 1
fi
podman exec "$ENDPOINT" grep -qF "$PUSH_BLOB" /data/certpush/authorized_keys2.backup
setup > "$WORK/setup-repeat.log"
grep -q 'changed=0' "$WORK/setup-repeat.log"
podman exec "$ENDPOINT" sh -c 'test "$(stat -c %a /usr)" = 775'
# Distinct admin identity remains usable; the push key cannot get a shell or transfer files.
podman exec "$CONTROLLER" ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i /root/admin root@device true
for command in id 'scp -t /tmp/x' internal-sftp 'install-cert extra'; do
    if podman exec "$CONTROLLER" ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i /root/push root@device "$command" </dev/null; then
        echo "FAIL: allowed forbidden command $command" >&2; exit 1
    fi
done
if podman exec "$CONTROLLER" sftp -b /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no \
    -i /root/push root@device; then
    echo 'FAIL: allowed SFTP subsystem' >&2; exit 1
fi
set +e
podman exec "$CONTROLLER" timeout 15 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ExitOnForwardFailure=yes \
    -N -R 0:localhost:22 -i /root/push root@device > "$WORK/fwd.log" 2>&1
fwd_rc=$?
set -e
if [ "$fwd_rc" -eq 0 ]; then
    echo 'FAIL: allowed forwarding' >&2
    exit 1
fi
# A hang (timeout) or transport failure is not proof of denial; require the
# explicit forwarding refusal from sshd.
grep -q 'forwarding failed' "$WORK/fwd.log" || {
    echo "FAIL: forwarding test inconclusive (rc=$fwd_rc)" >&2
    exit 1
}
# -tt requests a real PTY; OpenSSH must report allocation denied.
podman exec "$CONTROLLER" ssh -tt -o BatchMode=yes -o StrictHostKeyChecking=no -i /root/push \
    root@device id > "$WORK/pty.log" 2>&1 || true
grep -q 'PTY allocation request failed' "$WORK/pty.log"
seed v1
push
check_files v1
push > "$WORK/repeat.log"
grep -q 'changed=0' "$WORK/repeat.log"
test "$(podman exec "$ENDPOINT" cat /data/restarts | wc -l | tr -d ' ')" = 1
# With the device host key provisioned, strict host-key verification delivers too.
podman exec "$CONTROLLER" sh -c 'mkdir -p /root/.ssh && chmod 700 /root/.ssh && ssh-keyscan -t ed25519 device >> /root/.ssh/known_hosts'
push -e udm_certpush_host_key_checking=true > "$WORK/strict.log"
grep -q 'changed=0' "$WORK/strict.log"
test "$(podman exec "$ENDPOINT" cat /data/restarts | wc -l | tr -d ' ')" = 1
seed v2
push
check_files v2
for ext in crt key; do
    podman exec "$ENDPOINT" cat "/data/unifi-core/config/backup/unifi-core.$ext" > "$WORK/actual"
    cmp "$WORK/v1.$ext" "$WORK/actual"
done
seed v1
podman exec "$ENDPOINT" touch /data/fail-next
if push; then echo 'FAIL: restart failure was hidden' >&2; exit 1; fi
check_files v2
# Live TLS must serve v2, not merely leave the right PEM on disk.
podman exec "$CONTROLLER" bash -c 'timeout 10 openssl s_client -connect device:443 -servername udm.east.example.test </dev/null 2>/dev/null | openssl x509 -outform DER' > "$WORK/served.der"
openssl x509 -in "$WORK/v2.crt" -outform DER > "$WORK/expected.der"
cmp "$WORK/expected.der" "$WORK/served.der"
if push -e vault_address=https://vault-wrong:8200; then
    echo 'FAIL: Vault hostname validation was bypassed' >&2; exit 1
fi
check_files v2
podman exec "$VAULT" vault kv delete certs/rsa2048/udm.east.example.test >/dev/null
if push; then echo 'FAIL: missing Vault secret was hidden' >&2; exit 1; fi
check_files v2
# A missing push key file must fail the preflight: OpenSSH drops a nonexistent
# -i file and would fall back to default identities such as the admin key.
podman exec "$CONTROLLER" sh -c 'mkdir -p /root/.ssh && chmod 700 /root/.ssh && cp /root/admin /root/.ssh/id_ed25519 && chmod 0600 /root/.ssh/id_ed25519'
restarts_before=$(podman exec "$ENDPOINT" cat /data/restarts | wc -l | tr -d ' ')
if push -e udm_certpush_private_key_file=/nonexistent/certpush-key > "$WORK/missing-key.log" 2>&1; then
    echo 'FAIL: a missing push key fell back to another identity' >&2; exit 1
fi
grep -q 'push key file must exist' "$WORK/missing-key.log"
test "$restarts_before" = "$(podman exec "$ENDPOINT" cat /data/restarts | wc -l | tr -d ' ')"
check_files v2
echo 'PASS: bootstrap/repeat, restricted SSH/PTY/forwarding, controller-only Vault, install/rotate/repeat, rollback, live TLS, failure propagation'
