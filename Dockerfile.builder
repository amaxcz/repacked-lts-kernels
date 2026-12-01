FROM ubuntu:26.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gpgv python3.14 ubuntu-keyring \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /builder
COPY build_local.py config.toml deb_utils.py repack.py verify_upstream.py ./
USER 65534:65534
ENTRYPOINT ["python3.14", "/builder/build_local.py"]
