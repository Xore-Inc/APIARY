# Derived base image (#3923): ghcr.io/xore-inc/base-python:3.15-alpine.
# Same image as the upstream ref below, with every package fix its
# distribution already ships applied at build time. base-images.yml rebuilds
# it on a schedule, scans it and opens the re-pin PR. See docs/CI-CD.md, "Derived base images".
FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd

RUN apk --no-cache -U upgrade
RUN python3 -m pip install --no-cache-dir --upgrade pip setuptools
