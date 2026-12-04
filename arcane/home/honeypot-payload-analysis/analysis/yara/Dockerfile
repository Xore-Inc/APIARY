FROM ghcr.io/xore-inc/base-alpine:3.24@sha256:c3575271c0695d7b56052e0918af7f8fe8d1f13a139648267d85c61cdf88ad71
RUN apk add --no-cache python3 yara
WORKDIR /app
COPY scanner.py /app/scanner.py
COPY rules /rules
RUN mkdir -p /results
ENTRYPOINT ["python3", "/app/scanner.py"]
