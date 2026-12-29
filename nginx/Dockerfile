# nginx + ModSecurity-nginx connector + OWASP Core Rule Set, on top of the
# libmodsecurity image built from the project root (docker build -t modsecurity:3.0.19 .)
FROM modsecurity:3.0.19
RUN apt-get update && apt-get install -y --no-install-recommends zlib1g-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# nginx with the connector compiled in statically, so there is no module/version matching
RUN git clone --depth 1 --branch v1.0.6 https://github.com/owasp-modsecurity/ModSecurity-nginx /tmp/connector \
    && git clone --depth 1 --branch release-1.30.9 https://github.com/nginx/nginx /tmp/nginx \
    && cd /tmp/nginx \
    && auto/configure --sbin-path=/usr/sbin/nginx --conf-path=/etc/nginx/nginx.conf \
         --with-http_ssl_module --with-http_v2_module --with-http_realip_module --with-http_auth_request_module \
         --add-module=/tmp/connector \
    && make -j"$(nproc)" && make install \
    && rm -rf /tmp/nginx /tmp/connector \
    && echo /usr/local/modsecurity/lib > /etc/ld.so.conf.d/modsecurity.conf && ldconfig

RUN git clone --depth 1 --branch v4.32.0 https://github.com/coreruleset/coreruleset /etc/nginx/modsec/crs \
    && cp /etc/nginx/modsec/crs/crs-setup.conf.example /etc/nginx/modsec/crs/crs-setup.conf \
    && cp /src/unicode.mapping /etc/nginx/modsec/ \
    && cp /src/modsecurity.conf-recommended /etc/nginx/modsec/modsecurity.conf \
    && echo 'SecRuleEngine On' > /etc/nginx/modsec/engine.conf \
    && echo '# rules switched off in the GUI' > /etc/nginx/modsec/disabled.conf

COPY main.conf /etc/nginx/modsec/main.conf
COPY nginx.conf /etc/nginx/nginx.conf
COPY gui /etc/nginx/gui
COPY api.py /etc/nginx/api.py
# default settings.conf, in the exact form the GUI later rewrites
RUN cd /etc/nginx && python3 -c "import api; api.write_settings({k: v[2] for k, v in api.SETTINGS.items()})"
RUN nginx -t

EXPOSE 80 8081
STOPSIGNAL SIGQUIT
# api.py is the GUI backend (login, blocking switch); nginx stays PID 1 so it gets the stop signal
CMD ["sh", "-c", "python3 /etc/nginx/api.py & exec nginx -g 'daemon off;'"]
