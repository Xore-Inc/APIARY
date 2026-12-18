FROM ghcr.io/xore-inc/base-alpine:3.24@sha256:3f829d39fe4f1ea58ea5d2936dcbaaad738862229b8ba7608e30920c4e0fad6c
RUN apk add --no-cache python3 yara
WORKDIR /app
COPY scanner.py /app/scanner.py
COPY rules /rules
RUN mkdir -p /results
ENTRYPOINT ["python3", "/app/scanner.py"]
