# Clean-room Apache-2.0 reproducible container image for JANUS-AOT (v0.44.0)
FROM alpine:3.21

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

EXPOSE 8765
ENTRYPOINT ["janus-aot"]
CMD ["--help"]
