"""Observe both TLS 1.3 CertificateVerify messages in a disposable tenant fixture."""
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path

SERVER = "service.tenant-a.qt.test"
CLIENT = "agent.tenant-a.qt.test"

def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=10, text=True).stdout

def authority(tenant):
    openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", tenant+".key")
    openssl("req", "-new", "-x509", "-key", tenant+".key", "-days", "2", "-subj", "/CN=isolated-"+tenant,
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", tenant+".pem")

def leaf(label, tenant, dns, usage):
    openssl("genpkey", "-algorithm", "ML-DSA-65", "-out", label+".key")
    openssl("req", "-new", "-key", label+".key", "-subj", "/CN="+dns, "-out", label+".csr")
    Path(label+".ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="+usage+"\nsubjectAltName=DNS:"+dns+"\n")
    openssl("x509", "-req", "-in", label+".csr", "-CA", tenant+".pem", "-CAkey", tenant+".key", "-days", "1",
            "-extfile", label+".ext", "-out", label+".pem")

def connect(label=None, dns=SERVER, group="X25519MLKEM768", trace=None):
    args=["openssl","s_client","-connect","127.0.0.1:8443","-tls1_3","-groups",group,"-servername",dns,
          "-verify_hostname",dns,"-verify_return_error","-no-CAfile","-no-CApath","-no-CAstore","-CAfile","A.pem",
          "-brief","-ign_eof"]
    if label:
        args+=["-cert",label+".pem","-key",label+".key"]
    if trace:
        args+=["-msg","-msgfile",trace]
    return subprocess.run(args,input="GET / HTTP/1.0\r\nHost: "+dns+"\r\n\r\n",text=True,capture_output=True,timeout=7)

def experiment():
    version=openssl("version").split(" (")[0]
    authority("A");authority("B")
    leaf("server","A",SERVER,"serverAuth")
    leaf("client","A",CLIENT,"clientAuth")
    leaf("foreign","B",CLIENT,"clientAuth")
    leaf("other","A","other.tenant-a.qt.test","clientAuth")
    folder=Path.cwd()
    config=folder/"nginx.conf"
    config.write_text(f"""pid {folder}/nginx.pid;
error_log stderr error;
events {{}}
http {{
 access_log off;
 client_body_temp_path {folder}/client; proxy_temp_path {folder}/proxy; fastcgi_temp_path {folder}/fastcgi;
 scgi_temp_path {folder}/scgi; uwsgi_temp_path {folder}/uwsgi;
 map $ssl_client_s_dn $allowed {{default 0; "CN={CLIENT}" 1;}}
 server {{
  listen 127.0.0.1:8443 ssl; server_name {SERVER}; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;
  ssl_certificate {folder}/server.pem; ssl_certificate_key {folder}/server.key;
  ssl_client_certificate {folder}/A.pem; ssl_verify_client on;
  location / {{if ($allowed = 0) {{return 403;}} return 200 "managed peer verified";}}
 }}
}}
""")
    nginx=subprocess.Popen(["nginx","-c",str(config),"-g","daemon off;"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if nginx.poll() is not None:
                raise RuntimeError("fixture server failed to start")
            try:
                with socket.create_connection(("127.0.0.1",8443),timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        good=connect("client",trace="handshake")
        if good.returncode or "200 OK" not in good.stdout or "managed peer verified" not in good.stdout or "Verification: OK" not in good.stderr:
            raise RuntimeError("authenticated mTLS request failed")
        transcript=Path("handshake").read_text()
        query=r"(<<<|>>>) TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], CertificateVerify\s*\n\s*0f [0-9a-f]{2} [0-9a-f]{2} [0-9a-f]{2} ([0-9a-f]{2}) ([0-9a-f]{2})"
        signatures={direction:first+second for direction,first,second in re.findall(query,transcript)}
        if signatures!={"<<<":"0905",">>>":"0905"}:
            raise RuntimeError("missing measured ML-DSA-65 CertificateVerify in one or both directions "+str(signatures))
        if not re.search(r"(?:Negotiated TLS1.3 group|Peer Temp Key|Server Temp Key):\s*X25519MLKEM768",good.stderr,re.I):
            raise RuntimeError("hybrid group missing from negotiated session")
        controls={}
        for why,kw in [("missing_client",{}),("foreign_root",{"label":"foreign"}),("wrong_client_name",{"label":"other"}),
                       ("wrong_server_name",{"label":"client","dns":"different.qt.test"}),("hybrid_unavailable",{"label":"client","group":"X25519"})]:
            denied=connect(**kw)
            http=re.search(r"HTTP/\d\.\d (\d{3})",denied.stdout)
            if why=="wrong_client_name":
                if not http or http[1]!="403": raise RuntimeError("client identity authorization failure not observed")
            elif why in ("wrong_server_name","hybrid_unavailable"):
                if not denied.returncode: raise RuntimeError("TLS policy failed open: "+why)
            elif not denied.returncode and (not http or http[1] not in ("400","403")):
                raise RuntimeError("client authentication failure not observed: "+why)
            if "200 OK" in denied.stdout: raise RuntimeError("negative control accepted")
            controls[why]="HTTP "+http[1] if http else "TLS rejected"
        nginx_version=subprocess.run(["nginx","-v"],capture_output=True,text=True,check=True).stderr.strip()
        print(json.dumps({"client":version,"server":nginx_version,"protocol":"TLSv1.3","group":"X25519MLKEM768",
                          "server_identity":SERVER,"client_identity":CLIENT,"server_certificate_verify":"ML-DSA-65 (0x0905)",
                          "client_certificate_verify":"ML-DSA-65 (0x0905)","http":200,"controls":controls},indent=2))
    finally:
        nginx.terminate();nginx.wait(timeout=5)

if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="qt-mtls-") as tmp:
        os.chdir(tmp);experiment()
