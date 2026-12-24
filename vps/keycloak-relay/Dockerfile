# The relay between Traefik and Keycloak on the edge node: nginx with the one
# configuration beside this file (what it does and why is written there). Our
# Alpine base with the distribution's own nginx, because it is rebuilt when a
# fix ships. Runs as an ordinary user; only /tmp has to be writable.
FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:83acee8b1bd9a26708d36049f5e762f10b5a9b83dcd8292453dd30a5ca151e74

RUN apk --no-cache -U upgrade \
    && apk --no-cache add nginx \
    && rm -rf /etc/nginx/http.d /var/www/localhost
COPY nginx.conf /etc/nginx/nginx.conf

USER 101:102
RUN ["nginx", "-t", "-e", "/dev/stderr"]
EXPOSE 8080
ENTRYPOINT ["nginx", "-e", "/dev/stderr"]
