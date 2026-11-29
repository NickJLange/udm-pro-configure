"""Run as root in a disposable Linux container; never uses appliance paths.

python3 -m unittest discover -s tests -v
"""
import base64
import contextlib
import datetime
import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import ssl
import signal
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

ROLE = Path(__file__).resolve().parents[1]
HOST = "udm.east.example.test"
NAMES = ("unifi-core.crt", "unifi-core-direct.crt", "unifi-core.key", "unifi-core-direct.key")


class InstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now = datetime.datetime.now(datetime.timezone.utc)
        cls.ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
        cls.ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                  .public_key(cls.ca_key.public_key()).serial_number(1)
                  .not_valid_before(cls.now - datetime.timedelta(days=2))
                  .not_valid_after(cls.now + datetime.timedelta(days=30))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                  .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                      key_encipherment=False, data_encipherment=False, key_agreement=False,
                      key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                  .add_extension(x509.SubjectKeyIdentifier.from_public_key(cls.ca_key.public_key()), critical=False)
                  .sign(cls.ca_key, hashes.SHA256()))
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/root")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cert_dir = self.root / "certs"
        self.cert_dir.mkdir()
        self.config_dir = self.root / "certpush"
        self.config_dir.mkdir()
        (self.config_dir / "hostname").write_text(HOST + "\n")
        self.ca_file = self.root / "ca.crt"
        self.ca_file.write_bytes(self.ca.public_bytes(serialization.Encoding.PEM))
        self.events = self.root / "restarts"
        self.restart_failure = self.root / "fail-next"
        self.unready = self.root / "unready-next"
        self.service = self.root / "systemctl"
        self.service.write_text(f'''#!/bin/sh
case "$*" in
 'restart unifi-core')
   echo restart >> '{self.events}'
   if test -e '{self.restart_failure}'; then rm '{self.restart_failure}'; exit 1; fi ;;
 'is-active --quiet unifi-core')
   if test -e '{self.unready}'; then exit 1; fi ;;
 *) exit 99 ;;
esac
''')
        self.service.chmod(0o700)
        source = ROLE / "files/install-cert"
        self.assertTrue(source.is_file(), "restricted installer has not been implemented")
        loader = importlib.machinery.SourceFileLoader("udm_installer", str(source))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.installer = importlib.util.module_from_spec(spec)
        loader.exec_module(self.installer)
        self.installer.CERT_DIR = self.cert_dir
        self.installer.CONFIG_DIR = self.config_dir
        self.installer.CA_FILE = self.ca_file
        self.installer.SYSTEMCTL = str(self.service)
        self.installer.READY_TIMEOUT = 0.05
        self.installer.READY_INTERVAL = 0.01
        old_payload = self.payload(key=self.other_key)
        self.old = {name: old_payload["private_key" if name.endswith(".key") else "certificate"].encode()
                    for name in NAMES}
        for name, value in self.old.items():
            (self.cert_dir / name).write_bytes(value)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(0.05)
        self.installer.TLS_PORT = self.listener.getsockname()[1]
        self.tls_mode = "live"
        self.stop_tls = threading.Event()
        self.tls_thread = threading.Thread(target=self.serve_tls)
        self.tls_thread.start()
        self.addCleanup(self.close_tls)

    def serve_tls(self):
        while not self.stop_tls.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            with connection:
                connection.settimeout(0.1)
                if self.tls_mode == "unavailable":
                    continue
                try:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    directory = self.cert_dir if self.tls_mode == "live" else self.cert_dir / "backup"
                    context.load_cert_chain(directory / "unifi-core.crt", directory / "unifi-core.key")
                    with context.wrap_socket(connection, server_side=True):
                        pass
                except (OSError, ssl.SSLError):
                    pass

    def close_tls(self):
        self.stop_tls.set()
        self.tls_thread.join(timeout=2)
        self.listener.close()
        self.assertFalse(self.tls_thread.is_alive())

    def payload(self, hostname=HOST, key=None, before=None, after=None, trusted=True):
        key = key or self.key
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
                .issuer_name(self.ca.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(before or self.now - datetime.timedelta(hours=1))
                .not_valid_after(after or self.now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()), critical=False)
                .sign(self.ca_key if trusted else self.other_key, hashes.SHA256()))
        return {"certificate": cert.public_bytes(serialization.Encoding.PEM).decode(),
                "private_key": key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()}

    def invoke(self, payload, command="install-cert"):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": command}), \
                mock.patch("sys.argv", ["install-cert"]), \
                mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(raw))), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = self.installer.main()
        return status, output.getvalue()

    def installed(self):
        return {name: (self.cert_dir / name).read_bytes() for name in NAMES}

    def test_valid_install_repeat_and_rotation_preserve_backups(self):
        first = self.payload()
        status, out = self.invoke(first)
        self.assertEqual(status, 0, out)
        self.assertEqual(json.loads(out), {"changed": True})
        for name in NAMES:
            expected = first["private_key" if name.endswith(".key") else "certificate"].encode()
            self.assertEqual((self.cert_dir / name).read_bytes(), expected)
            self.assertEqual((self.cert_dir / name).stat().st_mode & 0o777, 0o644)
            self.assertEqual((self.cert_dir / "backup" / name).read_bytes(), self.old[name])
        status, out = self.invoke(first)
        self.assertEqual(status, 0, out)
        self.assertEqual(json.loads(out), {"changed": False})
        self.assertEqual(self.events.read_text().splitlines(), ["restart"])
        previous = self.installed()
        status, out = self.invoke(self.payload(key=self.other_key))
        self.assertEqual(status, 0, out)
        self.assertEqual(self.events.read_text().splitlines(), ["restart", "restart"])
        for name in NAMES:
            self.assertEqual((self.cert_dir / "backup" / name).read_bytes(), previous[name])

    def test_rejected_inputs_never_change_files_or_restart(self):
        good = self.payload()
        mismatched = dict(good, private_key=self.other_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode())
        encrypted = dict(good, private_key=self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"secret")).decode())
        cases = [b"not-json", b"x" * (256 * 1024 + 1), {},
                 dict(good, destination="/root/.ssh/authorized_keys"),
                 dict(good, private_key=[]), mismatched, encrypted,
                 self.payload(hostname="udm.west.example.test"),
                 self.payload(after=self.now - datetime.timedelta(minutes=1)),
                 self.payload(before=self.now + datetime.timedelta(hours=1),
                              after=self.now + datetime.timedelta(days=2)),
                 self.payload(trusted=False)]
        for payload in cases:
            with self.subTest(payload_type=type(payload).__name__):
                status, out = self.invoke(payload)
                self.assertNotEqual(status, 0, out)
                self.assertNotIn("PRIVATE KEY", out)
                self.assertEqual(self.installed(), self.old)
                self.assertFalse(self.events.exists())
        for command in ["", "id", "install-cert extra", "sh -c id", "internal-sftp", "scp -t /tmp/x"]:
            status, out = self.invoke(good, command)
            self.assertNotEqual(status, 0, out)
            self.assertEqual(self.installed(), self.old)
        duplicate = ('{"certificate": "ignored",' + json.dumps(good)[1:]).encode()
        self.assertNotEqual(self.invoke(duplicate)[0], 0)
        self.assertFalse(self.events.exists())

    def test_symlinks_special_files_and_unsafe_directories_are_rejected(self):
        victim = self.root / "victim"
        victim.write_bytes(b"untouched")
        dest = self.cert_dir / NAMES[0]
        dest.unlink()
        dest.symlink_to(victim)
        self.assertNotEqual(self.invoke(self.payload())[0], 0)
        self.assertEqual(victim.read_bytes(), b"untouched")
        dest.unlink()
        os.mkfifo(dest)
        self.assertNotEqual(self.invoke(self.payload())[0], 0)
        dest.unlink()
        dest.write_bytes(self.old[NAMES[0]])
        self.cert_dir.chmod(0o777)
        self.assertNotEqual(self.invoke(self.payload())[0], 0)
        self.assertFalse(self.events.exists())

    def test_lock_denies_concurrent_install_without_touching_live_state(self):
        # 0600 so the denial is the lock itself, not the unsafe-file check.
        lock_fd = os.open(self.config_dir / "install.lock",
                          os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(lock_fd, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            status, out = self.invoke(self.payload())
        self.assertNotEqual(status, 0, out)
        self.assertEqual(self.installed(), self.old)
        self.assertFalse(self.events.exists())

    def test_restart_and_readiness_failures_restore_previous_files(self):
        for marker in [self.restart_failure, self.unready]:
            with self.subTest(marker=marker.name):
                marker.touch()
                status, out = self.invoke(self.payload())
                self.assertNotEqual(status, 0, out)
                self.assertEqual(self.installed(), self.old)
                self.assertNotIn("PRIVATE KEY", out)
                marker.unlink(missing_ok=True)
        self.assertEqual(len(self.events.read_text().splitlines()), 4)

    def test_internally_corrupt_private_key_is_rejected_before_writes(self):
        payload = self.payload()
        # Alter the RSA CRT coefficient without changing its matching public key.
        der = bytearray(self.key.private_bytes(serialization.Encoding.DER,
                        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        der[-1] ^= 1
        payload["private_key"] = ("-----BEGIN RSA PRIVATE KEY-----\n" +
                                  base64.encodebytes(der).decode() + "-----END RSA PRIVATE KEY-----\n")
        path = self.root / "corrupt.key"
        path.write_text(payload["private_key"])
        exported = subprocess.check_output(["openssl", "pkey", "-in", str(path), "-pubout", "-outform", "DER"])
        self.assertEqual(exported, self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        status, out = self.invoke(payload)
        self.assertNotEqual(status, 0, out)
        self.assertEqual(self.installed(), self.old)
        self.assertFalse(self.events.exists())

    def test_active_service_with_unavailable_or_wrong_tls_never_succeeds(self):
        for mode in ["unavailable", "backup"]:
            with self.subTest(mode=mode):
                self.tls_mode = mode
                status, out = self.invoke(self.payload())
                self.assertNotEqual(status, 0, out)
                self.assertEqual(self.installed(), self.old)
                if mode == "unavailable":
                    self.assertIn("recovery incomplete", out)
                else:
                    self.assertIn("previous files and service restored", out)
        self.tls_mode = "unavailable"
        status, out = self.invoke({"certificate": self.old[NAMES[0]].decode(),
                                   "private_key": self.old[NAMES[2]].decode()})
        self.assertNotEqual(status, 0, out)
        self.assertEqual(self.installed(), self.old)

    def test_allocation_exhaustion_after_first_replace_cannot_prevent_rollback(self):
        allocate, replace, open_file = tempfile.mkstemp, os.replace, Path.open
        def no_new_files_after_live_change(*args, **kwargs):
            if self.installed() != self.old:
                raise OSError("persistent allocation exhaustion")
            return allocate(*args, **kwargs)
        def no_writes_after_live_change(path, mode="r", *args, **kwargs):
            if any(flag in mode for flag in "wxa") and self.installed() != self.old:
                raise OSError("persistent allocation exhaustion")
            return open_file(path, mode, *args, **kwargs)
        failed = False
        def fail_second_replace(src, dest):
            nonlocal failed
            if Path(dest) == self.cert_dir / NAMES[1] and not failed:
                failed = True
                raise OSError("injected replacement failure")
            return replace(src, dest)
        with mock.patch.object(self.installer.tempfile, "mkstemp", side_effect=no_new_files_after_live_change), \
                mock.patch.object(Path, "open", new=no_writes_after_live_change), \
                mock.patch.object(self.installer.os, "replace", side_effect=fail_second_replace):
            status, out = self.invoke(self.payload())
        self.assertNotEqual(status, 0, out)
        self.assertEqual(self.installed(), self.old)
        self.assertIn("previous files and service restored", out)

    def test_mid_install_failure_restores_already_replaced_files(self):
        replace = os.replace
        triggered = False
        def fail_once(src, dest):
            nonlocal triggered
            if Path(dest) == self.cert_dir / NAMES[1] and not triggered:
                triggered = True
                raise OSError("simulated full filesystem")
            return replace(src, dest)
        with mock.patch.object(self.installer.os, "replace", side_effect=fail_once):
            status, out = self.invoke(self.payload())
        self.assertTrue(triggered)
        self.assertNotEqual(status, 0, out)
        self.assertEqual(self.installed(), self.old)

    def test_backup_publication_and_restore_failures_are_both_reported(self):
        replace, stage_file = os.replace, self.installer.stage_file
        # A previous generation must exist so the publication rollback actually
        # stages and restores prior entries.
        backup = self.cert_dir / "backup"
        backup.mkdir()
        for name in NAMES:
            (backup / name).write_bytes(self.old[name])
        def fail_backup_publication(src, dest):
            if Path(dest) == backup / NAMES[0]:
                raise OSError("injected backup publication failure")
            return replace(src, dest)
        def fail_prior_restore(path, *args, **kwargs):
            if "prior-" in str(path):
                raise OSError("injected restore staging failure")
            return stage_file(path, *args, **kwargs)
        with mock.patch.object(self.installer.os, "replace", side_effect=fail_backup_publication), \
                mock.patch.object(self.installer, "stage_file", side_effect=fail_prior_restore):
            status, out = self.invoke(self.payload())
        self.assertNotEqual(status, 0, out)
        self.assertEqual(self.installed(), self.old)
        self.assertIn("previous backup could not be fully restored", out)

    def test_signal_during_rollback_completes_every_restore(self):
        replace = os.replace
        triggered = False
        restored = []
        def fail_once(src, dest):
            nonlocal triggered
            if Path(dest) == self.cert_dir / NAMES[1] and not triggered:
                triggered = True
                raise OSError("simulated rotation failure")
            return replace(src, dest)
        def record_and_signal(src, dest):
            result = fail_once(src, dest)
            restored.append(f"{Path(src).name}->{Path(dest).name}")
            if triggered and sum(name.startswith("restore-") for name in restored) == 1:
                # Delivered while recovery runs; the deferral must ignore it.
                os.kill(os.getpid(), signal.SIGTERM)
            return result
        prior = signal.getsignal(signal.SIGTERM)
        # The test process itself must survive if the deferral window is missed.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        self.addCleanup(signal.signal, signal.SIGTERM, prior)
        with mock.patch.object(self.installer.os, "replace", side_effect=record_and_signal):
            status, out = self.invoke(self.payload())
        self.assertTrue(triggered)
        self.assertNotEqual(status, 0, out)
        self.assertEqual(self.installed(), self.old)
        self.assertIn("previous files and service restored", out)
        for name in NAMES:
            self.assertTrue(any(entry.startswith("restore-" + name + "->")
                                for entry in restored),
                            f"restore of {name} did not run: {restored}")


class KeySetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/root")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        source = ROLE / "files/configure-key"
        self.assertTrue(source.is_file(), "key restriction setup has not been implemented")
        loader = importlib.machinery.SourceFileLoader("udm_key_setup", str(source))
        self.setup = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(self.setup)
        self.setup.AUTHORIZED_KEYS = self.root / "authorized_keys"
        self.setup.CONFIG_DIR = self.root
        self.admin = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode() + " admin"
        self.push = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode() + " push"
        self.before = self.admin + '\n' + self.push + '\ncommand="old command",no-pty ' + self.push + '\n'
        self.setup.AUTHORIZED_KEYS.write_text(self.before)

    def invoke(self, **values):
        payload = {"admin_key": self.admin, "push_key": self.push}
        payload.update(values)
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(json.dumps(payload))), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = self.setup.main()
        return status, out.getvalue()

    def test_setup_removes_unrestricted_duplicates_preserves_admin_and_repeats(self):
        status, out = self.invoke()
        self.assertEqual(status, 0, out)
        self.assertTrue(json.loads(out)["changed"])
        expected = self.admin + '\nrestrict,command="/data/certpush/install-cert" ' + self.push + '\n'
        self.assertEqual(self.setup.AUTHORIZED_KEYS.read_text(), expected)
        self.assertEqual((self.root / "authorized_keys.backup").read_text(), self.before)
        self.assertEqual(self.setup.AUTHORIZED_KEYS.stat().st_mode & 0o777, 0o600)
        status, out = self.invoke()
        self.assertEqual(status, 0, out)
        self.assertFalse(json.loads(out)["changed"])

    def test_free_form_key_comments_are_preserved_and_do_not_hide_duplicates(self):
        self.admin += " John's laptop"
        self.push += ' unclosed "comment'
        self.before = self.admin + '\n' + self.push + '\n'
        self.setup.AUTHORIZED_KEYS.write_text(self.before)
        status, out = self.invoke()
        self.assertEqual(status, 0, out)
        expected = self.admin + '\nrestrict,command="/data/certpush/install-cert" ' + self.push + '\n'
        self.assertEqual(self.setup.AUTHORIZED_KEYS.read_text(), expected)

    def test_setup_also_removes_push_key_from_authorized_keys2(self):
        secondary = self.root / "authorized_keys2"
        secondary.write_text(self.push + '\n' + self.admin + '\n')
        status, out = self.invoke()
        self.assertEqual(status, 0, out)
        self.assertEqual(secondary.read_text(), self.admin + '\n')
        self.assertEqual((self.root / "authorized_keys2.backup").read_text(), self.push + '\n' + self.admin + '\n')
        self.assertEqual(self.setup.AUTHORIZED_KEYS.read_text().count(self.push), 1)

    def test_setup_rejects_admin_key_reuse_missing_admin_and_key_injection(self):
        for kwargs in [{"push_key": self.admin}, {"admin_key": self.push, "push_key": self.push},
                       {"admin_key": self.admin.replace("admin", "x").replace("AAAA", "BBBB", 1)},
                       {"push_key": self.push + '\nssh-rsa injected'}]:
            status, out = self.invoke(**kwargs)
            self.assertNotEqual(status, 0, out)
            self.assertEqual(self.setup.AUTHORIZED_KEYS.read_text(), self.before)


if __name__ == "__main__":
    unittest.main()
