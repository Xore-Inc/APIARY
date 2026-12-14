# tanner's PHP eval sandbox (#4629). Serves server.php: tanner's
# PHPSandboxHelper POSTs the php_code_injection / php_object_injection / rfi
# code here and reads back {"stdout", "file_md5"}.
#
# mushorg/phpox (pinned 55a6cbdc until #4629) is no longer cloned: its entry
# point (sandbox.py) binds 127.0.0.1, reads a multipart field tanner never
# sends, and runs a generated sandbox.php that needs the PHP 5 era BFR
# extension (rename_function/override_function), so on any PHP 8 image it
# cannot evaluate anything. The old CMD served a non-existent index.php and
# every evaluation answered an HTML error (tanner: "unexpected mimetype").
# server.php keeps the contract and does upstream's function replacement the
# PHP 8 way (disabled built-ins redefined by prepend.php), see its header.
FROM ghcr.io/xore-inc/base-php:8.6-cli-alpine@sha256:9b549e5491b3a3f6453080f6617a8b472c24d33dcf78eceb4242fe2a19c72443

LABEL maintainer="honeypot-stack"

# #877: never uid 0. The server only reads /opt/phpox and writes the /tmp
# tmpfs the compose file provides (one 0700 directory per evaluation).
RUN addgroup -S phpox && adduser -S -G phpox phpox
COPY server.php prepend.php /opt/phpox/
USER phpox

WORKDIR /opt/phpox
EXPOSE 8088
# Four workers so one payload that runs its full 3 s does not hold up the
# next request.
ENV PHP_CLI_SERVER_WORKERS=4
# A GET answers 405 with a JSON body; any answer means the server is up.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["php", "-r", "exit(@file_get_contents('http://127.0.0.1:8088/', false, stream_context_create(['http' => ['ignore_errors' => true, 'timeout' => 4]])) === false ? 1 : 0);"]
CMD ["php", "-S", "0.0.0.0:8088", "server.php"]
