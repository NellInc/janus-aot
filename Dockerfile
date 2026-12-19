# Clean-room Apache-2.0 reproducible container image for JANUS-AOT
FROM alpine:3.21

ARG JANUS_VERSION=1.6.0

LABEL org.opencontainers.image.source="https://github.com/NellInc/janus-aot" \
      org.opencontainers.image.url="https://janusrecomp.org" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${JANUS_VERSION}" \
      org.opencontainers.image.title="JANUS-AOT" \
      org.opencontainers.image.description="Clean-room Apache-2.0 universal AOT kernel driver, firmware, and userland binary recompiler across 33 CPU ISAs, 56 formats, and 144 targets."

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    JANUS_NO_ROSETTA=1

RUN apk add --no-cache \
    python3 \
    py3-pip \
    py3-capstone \
    py3-pefile \
    clang19 \
    lld \
    gcc \
    musl-dev \
    nodejs \
    tcpdump \
    && if [ -x /usr/bin/clang-19 ] && [ ! -e /usr/bin/clang ]; then ln -s /usr/bin/clang-19 /usr/bin/clang; fi

WORKDIR /opt/janus-aot
COPY . /opt/janus-aot

RUN pip install --no-cache-dir --break-system-packages "setuptools>=77.0" \
    && pip install --no-cache-dir --break-system-packages --no-build-isolation --no-deps .

# Exercise the installed package in each final architecture before promotion.
RUN cd /tmp && janus-aot --help > /dev/null \
    && janus-aot catalog > janus-catalog.json \
    && python3 -c 'import json; d=json.load(open("janus-catalog.json")); raise SystemExit(len(d["targets"]) < 144 or len(d["builtins"]) < 94)' \
    && janus-aot test-run unix_v7_pdp11_aout > janus-check.json \
    && python3 -c 'import json; d=json.load(open("janus-check.json")); raise SystemExit(d.get("passed") is not True or d.get("detected_sentinel") != "JANUS-UNIX-V7-PDP11-1975!")' \
    && rm janus-catalog.json janus-check.json

EXPOSE 8765
ENTRYPOINT ["janus-aot"]
CMD ["--help"]
