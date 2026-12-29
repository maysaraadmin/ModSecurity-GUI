FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git build-essential autoconf automake libtool pkg-config \
      bison flex python3 \
      libyajl-dev libcurl4-openssl-dev liblmdb-dev liblua5.4-dev libmaxminddb-dev \
      libpcre2-dev libxml2-dev libfuzzy-dev \
    && rm -rf /var/lib/apt/lists/*

# The release tree ships others/libinjection and others/mbedtls empty (git submodules),
# so take them from the matching upstream tag, at the commits that tag pins.
RUN git clone --depth 1 --branch v3.0.19 --recurse-submodules --shallow-submodules \
      https://github.com/owasp-modsecurity/ModSecurity /upstream

COPY . /src
WORKDIR /src
RUN cp -a /upstream/others/libinjection/. others/libinjection/ \
    && cp -a /upstream/others/mbedtls/. others/mbedtls/ \
    && rm -rf /upstream

RUN ./build.sh \
    && ./configure --with-lmdb \
    && make -j"$(nproc)" \
    && make install
