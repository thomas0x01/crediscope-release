"""Verify a frozen server child through a loopback MITM TLS proxy.

Local proxy-only check:
    python scripts/tls_mitm_probe.py --self-test

Windows CI check using the real frozen shim and CurrentUser certificate store:
    python scripts/tls_mitm_probe.py --server src/crediscope-llm/dist/crediscope-server.exe
"""
from __future__ import annotations

import argparse
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOST = "mitm.test"
URL = f"https://{HOST}/health"
ROOT_STORE_REG_PATH = "Software\\Microsoft\\SystemCertificates\\Root"


def make_certificates(directory: Path) -> tuple[Path, Path, Path, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, f"Crediscope MITM Test {uuid.uuid4().hex}")])
    now = datetime.now(timezone.utc)
    root = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(hours=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), critical=True)
            .sign(root_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
            .issuer_name(name).public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(root_key, hashes.SHA256()))
    root_der = directory / "root.cer"
    root_pem = directory / "root.pem"
    leaf_pem = directory / "leaf.pem"
    root_der.write_bytes(root.public_bytes(serialization.Encoding.DER))
    root_pem.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    leaf_pem.write_bytes(leaf.public_bytes(serialization.Encoding.PEM)
                         + leaf_key.private_bytes(
                             serialization.Encoding.PEM,
                             serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption()))
    return root_der, root_pem, leaf_pem, root.fingerprint(hashes.SHA1()).hex()


def read_headers(connection: socket.socket) -> bytes:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(8192)
        if not chunk:
            raise RuntimeError("incomplete HTTP headers")
        data.extend(chunk)
        if len(data) > 65536:
            raise RuntimeError("HTTP headers exceed limit")
    return bytes(data)


def handle_connection(connection: socket.socket, context: ssl.SSLContext) -> None:
    with connection:
        connection.settimeout(20)
        request = read_headers(connection)
        first_line = request.split(b"\r\n", 1)[0]
        if first_line not in {f"CONNECT {HOST}:443 HTTP/1.0".encode(),
                              f"CONNECT {HOST}:443 HTTP/1.1".encode()}:
            raise RuntimeError(f"unexpected proxy request: {first_line!r}")
        connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        with context.wrap_socket(connection, server_side=True) as tls:
            request_line = read_headers(tls).split(b"\r\n", 1)[0]
            if request_line not in {b"GET /health HTTP/1.1", f"GET {URL} HTTP/1.1".encode()}:
                raise RuntimeError(f"unexpected HTTPS request: {request_line!r}")
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        b"Content-Type: text/plain\r\nConnection: close\r\n\r\nOK")


def start_proxy(context: ssl.SSLContext) -> tuple[int, threading.Thread, list[BaseException], socket.socket]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(90)
    errors: list[BaseException] = []

    def run() -> None:
        try:
            connection, _ = listener.accept()
            handle_connection(connection, context)
        except BaseException as exc:
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=run, name="mitm-test-proxy")
    thread.start()
    return listener.getsockname()[1], thread, errors, listener


def remove_root_certificate(fingerprint: str) -> None:
    import winreg

    path = ROOT_STORE_REG_PATH + f"\\Certificates\\{fingerprint.upper()}"
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        print(f"MITM root cleanup failed: {exc}", file=sys.stderr)


def install_root_certificate(root_der: Path, fingerprint: str) -> None:
    import ctypes
    import winreg
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    open_store = crypt32.CertOpenStore
    open_store.argtypes = [wintypes.LPVOID, wintypes.DWORD, wintypes.HANDLE,
                           wintypes.DWORD, wintypes.LPVOID]
    open_store.restype = wintypes.HANDLE
    add_certificate = crypt32.CertAddEncodedCertificateToStore
    add_certificate.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(ctypes.c_byte),
        wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    ]
    add_certificate.restype = wintypes.BOOL
    close_store = crypt32.CertCloseStore
    close_store.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    close_store.restype = wintypes.BOOL
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, ROOT_STORE_REG_PATH, 0,
                                winreg.KEY_READ | winreg.KEY_WRITE) as key:
            store = open_store(4, 0, None, 0, key.handle)
            if not store:
                raise OSError(ctypes.get_last_error(), "CertOpenStore(REG) failed")
            try:
                data = root_der.read_bytes()
                buffer = ctypes.create_string_buffer(data)
                if not add_certificate(store, 1, ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)),
                                       len(data), 3, None):
                    raise OSError(ctypes.get_last_error(), "CertAddEncodedCertificateToStore failed")
            finally:
                close_store(store, 0)
        certutil("-user", "-store", "Root", fingerprint)
    except BaseException:
        remove_root_certificate(fingerprint)
        raise


def certutil(*args: str) -> None:
    result = subprocess.run(["certutil", *args], capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=30)
    if result.returncode:
        raise RuntimeError(f"certutil {args[0]} failed: {result.stdout[-1000:]}{result.stderr[-1000:]}")


def run_probe(command: list[str], port: int, ca_pem: Path | None) -> subprocess.CompletedProcess:
    environment = os.environ.copy()
    for key in ("ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy",
                "NO_PROXY", "no_proxy", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE",
                "MITM_TEST_CA"):
        environment.pop(key, None)
    environment["HTTPS_PROXY"] = f"http://127.0.0.1:{port}"
    environment["https_proxy"] = f"http://127.0.0.1:{port}"
    environment["PYTHONUTF8"] = "1"
    if ca_pem is not None:
        environment["MITM_TEST_CA"] = str(ca_pem)
    return subprocess.run(command, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120, env=environment)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test == (args.server is not None):
        parser.error("choose exactly one of --self-test or --server")
    if not args.self_test and os.name != "nt":
        parser.error("the frozen system-trust probe requires Windows")

    with tempfile.TemporaryDirectory(prefix="crediscope-mitm-") as temporary:
        directory = Path(temporary)
        root_der, root_pem, leaf_pem, fingerprint = make_certificates(directory)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(leaf_pem)
        port, thread, errors, listener = start_proxy(context)
        child = directory / "child.py"
        child.write_text(
            "import os\n"
            "import requests\n"
            f"response = requests.get({URL!r}, timeout=30, "
            "verify=os.environ.get('MITM_TEST_CA') or True)\n"
            "print(response.status_code)\n"
            "print(response.text)\n",
            encoding="utf-8")
        if args.self_test:
            command = [sys.executable, str(child)]
            ca_pem: Path | None = root_pem
        else:
            server = args.server.resolve()
            if not server.is_file():
                parser.error(f"frozen server not found: {server}")
            command = [str(server), "-u", str(child)]
            ca_pem = None
        installed = False
        try:
            if not args.self_test:
                install_root_certificate(root_der, fingerprint)
                installed = True
            result = run_probe(command, port, ca_pem)
            if result.returncode or "200\nOK" not in result.stdout.replace("\r\n", "\n"):
                raise RuntimeError(
                    f"child failed: rc={result.returncode}; "
                    f"stdout={result.stdout[-2000:]}; stderr={result.stderr[-2000:]}; "
                    f"proxy_errors={errors!r}")
        finally:
            listener.close()
            thread.join(timeout=40)
            if installed:
                remove_root_certificate(fingerprint)
        if thread.is_alive():
            raise RuntimeError("MITM proxy did not exit")
        if errors:
            raise RuntimeError(f"MITM proxy failed: {errors[0]}")
        print("MITM TLS + HTTP 200 passed; temporary root certificate removed"
              if installed else "Loopback MITM proxy self-test passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
