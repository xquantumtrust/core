"""Prove peer authentication on a loopback TLS socket. Emit public evidence only."""
import json
import os
import platform
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path

OPENSSL = os.environ.get("OPENSSL", "openssl")
NAME = "service.qt.test"


def run(*args, data=None, check=True):
    result = subprocess.run([OPENSSL, *args], input=data, capture_output=True,
                            text=True, timeout=12)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stderr[:500]}")
    return result


def x509_field(cert, label):
    body = run("x509", "-in", cert, "-text", "-noout").stdout
    return re.search(r"^\s*" + re.escape(label) + r":\s*(\S+)", body, re.M)[1]


def issue_chain():
    run("genpkey", "-algorithm", "ML-DSA-87", "-out", "root.key")
    run("req", "-new", "-x509", "-key", "root.key", "-out", "root.pem",
        "-subj", "/CN=QuantumTrust ephemeral root", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("genpkey", "-algorithm", "ML-DSA-65", "-out", "service.key")
    run("req", "-new", "-key", "service.key", "-out", "service.csr", "-subj", f"/CN={NAME}")
    Path("service.ext").write_text("basicConstraints=critical,CA:FALSE\n"
                                   "keyUsage=critical,digitalSignature\n"
                                   f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{NAME}\n")
    run("x509", "-req", "-in", "service.csr", "-CA", "root.pem", "-CAkey", "root.key",
        "-days", "1", "-extfile", "service.ext", "-out", "service.pem")


def connect(port, hostname, trust):
    args = ["s_client", "-connect", f"127.0.0.1:{port}", "-servername", hostname,
            "-verify_hostname", hostname, "-verify_return_error", "-no-CAfile", "-no-CApath",
            "-no-CAstore", "-tls1_3", "-groups", "X25519MLKEM768", "-brief", "-ign_eof"]
    if trust:
        args.extend(["-CAfile", "root.pem"])
    return run(*args, data=f"GET / HTTP/1.0\r\nHost: {hostname}\r\n\r\n", check=False)


def experiment():
    version = run("version").stdout.strip()
    issue_chain()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    command = [OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", "service.pem",
               "-key", "service.key", "-www", "-tls1_3", "-groups", "X25519MLKEM768"]
    server = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 5
        while True:
            if server.poll() is not None:
                raise RuntimeError("s_server exited: " + server.stderr.read()[:500])
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(.03)
        good = connect(port, NAME, True)
        if good.returncode or "HTTP/1.0 200" not in good.stdout or "Verification: OK" not in good.stderr:
            raise RuntimeError("trusted HTTPS request failed: " + good.stderr[:1500])
        protocol = re.search(r"Protocol version:\s*(\S+)", good.stderr)[1]
        signature = re.search(r"(?im)^\s*(?:Peer )?Signature type:\s*(\S+)", good.stderr)[1]
        group = re.search(r"(?im)^\s*(?:Negotiated TLS1.3 group|Peer Temp Key|Server Temp Key):\s*([^,\s]+)", good.stderr)[1]
        controls = {}
        for name, hostname, trusted, reason in [
            ("untrusted_root", NAME, False, r"unable to (?:get local issuer certificate|verify the first certificate)"),
            ("wrong_hostname", "other.qt.test", True, r"hostname mismatch")]:
            failed = connect(port, hostname, trusted)
            match = re.search(reason, failed.stderr, re.I)
            if not failed.returncode or not match or "HTTP/1.0 200" in failed.stdout:
                raise RuntimeError(f"{name} control failed: {failed.stderr[:500]}")
            controls[name] = match[0]
        leaf_sig = x509_field("service.pem", "Signature Algorithm")
        root_sig = x509_field("root.pem", "Signature Algorithm")
        public_key = x509_field("service.pem", "Public Key Algorithm")
        normalize = lambda name: name.replace("-", "").lower()
        if (protocol != "TLSv1.3" or normalize(signature) != "mldsa65" or
            group.upper() != "X25519MLKEM768" or normalize(root_sig) != "mldsa87" or
            normalize(leaf_sig) != "mldsa87" or normalize(public_key) != "mldsa65"):
            raise RuntimeError("observed algorithms failed the test profile")
        print(json.dumps(dict(os=platform.system(), architecture=platform.machine(), client=version,
                              server=version, hostname=NAME, http=200, protocol=protocol,
                              root_signature=root_sig, leaf_signature=leaf_sig, leaf_key=public_key,
                              certificate_verify=signature, negotiated_group=group, rejected=controls),
                         indent=2))
    finally:
        server.terminate()
        server.communicate(timeout=5)


if __name__ == "__main__":
    os.umask(0o077)
    initial_dir = os.getcwd()
    with tempfile.TemporaryDirectory(prefix="qt-pq-") as directory:
        os.chdir(directory)
        try:
            experiment()
        finally:
            os.chdir(initial_dir)
