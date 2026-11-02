# Optional deployment adapter, not included in the default Happy image.
FROM haproxy:3.4.7-alpine3.24@sha256:2caaf8b1a1ef67f3f1ea9b721f2821675d3ba4500fb518e23884fecb93e8dbaa
COPY docker/ingress/haproxy.cfg /usr/local/etc/haproxy/haproxy.cfg
COPY docker/ingress/*.md /usr/share/doc/happy-ingress/
USER 10001:10001
CMD ["haproxy", "-db", "-f", "/usr/local/etc/haproxy/haproxy.cfg"]
