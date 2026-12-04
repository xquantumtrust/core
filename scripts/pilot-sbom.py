"""Record shipped Linux package contents and bind the SPDX document to its Debian artifact."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

scanner = "anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
package = Path(sys.argv[1]).resolve()
if not re.fullmatch(r"quantumtrust-v[\d.]+-pilot\.\d+-linux-(?:amd64|arm64)\.deb", package.name):
    raise SystemExit("Expected signed-release package naming")
with tempfile.TemporaryDirectory(prefix="qt-core-sbom-") as directory:
    identity = str(os.getuid())+":"+str(os.getgid())
    if shutil.which("dpkg-deb"):
        subprocess.run(["dpkg-deb", "-x", package, directory], check=True)
    else:
        builder="golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34"
        subprocess.run(["docker","run","--rm","--network","none","--user",identity,"-v",str(package)+":/package.deb:ro","-v",directory+":/out",builder,"dpkg-deb","-x","/package.deb","/out"],check=True)
    cmd = ["docker","run","--rm","--network","none","--user",identity,"-e","SYFT_CHECK_FOR_APP_UPDATE=false","-v",directory+":/src:ro",scanner,
           "dir:/src","--source-name","quantumtrust-core","--source-version",package.name,"-o","spdx-json"]
    document = json.loads(subprocess.check_output(cmd))
    root = next(p for p in document["packages"] if p["name"]=="quantumtrust-core")
    root["packageFileName"] = package.name
    root["checksums"] = [{"algorithm":"SHA256","checksumValue":hashlib.sha256(package.read_bytes()).hexdigest()}]
    if len(document["packages"]) < 3 or document["spdxVersion"] != "SPDX-2.3":
        raise SystemExit("Expected compiled Go and module inventory")
    Path(str(package)+".spdx.json").write_text(json.dumps(document,indent=2,sort_keys=True)+"\n")
