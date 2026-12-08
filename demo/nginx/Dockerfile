# nginx from Debian trixie is linked against OpenSSL 3.5, so it can load
# ML-DSA keys and negotiate the X25519MLKEM768 hybrid group.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx-light \
 && rm -rf /var/lib/apt/lists/*
COPY nginx.conf /etc/nginx/nginx.conf
EXPOSE 8443 8444
CMD ["nginx", "-g", "daemon off;"]
