FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends nginx-light openssl=3.5.9-1~deb13u1 python3 && rm -rf /var/lib/apt/lists/*
COPY proof.py /opt/experiment/proof.py
USER 65534:65534
ENTRYPOINT ["python3","/opt/experiment/proof.py"]
