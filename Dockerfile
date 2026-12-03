# Turnkey JNISleuth-MCP Container (Python 3.12 + Unicorn + Jadx CLI + Studio UI + Streamable HTTP MCP)
# Build:  docker build -t jnisleuth-mcp:0.4.0 .
# Studio: docker run --rm -p 8765:8765 -v "$PWD:/work:ro" jnisleuth-mcp:0.4.0 ui --host 0.0.0.0 --port 8765 --apk /work/samples/banker_dropper.apk
# MCP:    docker run --rm -p 8766:8766 -v "$PWD:/work:ro" jnisleuth-mcp:0.4.0 mcp --transport http --host 0.0.0.0 --port 8766

FROM python:3.12-slim AS builder

ARG INSTALL_UNICORN=true
ARG JADX_VERSION=1.5.1

RUN apt-get update && apt-get install -y --no-install-recommends \
      curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Jadx CLI for real Java caller decompilation inside get_cross_boundary_slice
RUN mkdir -p /opt/jadx \
    && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o /tmp/jadx.zip \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && chmod +x /opt/jadx/bin/jadx \
    && rm -f /tmp/jadx.zip

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY ghidra_scripts ./ghidra_scripts
COPY ida_scripts ./ida_scripts

RUN pip install --no-cache-dir --prefix=/install . \
    && if [ "$INSTALL_UNICORN" = "true" ]; then pip install --no-cache-dir --prefix=/install "unicorn>=2.0.1"; fi

FROM python:3.12-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-17-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin jnisleuth

COPY --from=builder /install /usr/local
COPY --from=builder /opt/jadx /opt/jadx
ENV PATH="/opt/jadx/bin:${PATH}"

WORKDIR /app
COPY samples ./samples
COPY examples ./examples
COPY ghidra_scripts ./ghidra_scripts
COPY ida_scripts ./ida_scripts

RUN chown -R jnisleuth:jnisleuth /app
USER jnisleuth

# 8765 = JNISleuth Studio Web UI | 8766 = MCP Streamable HTTP endpoint (/mcp)
EXPOSE 8765 8766

ENTRYPOINT ["jnisleuth"]
CMD ["ui", "--host", "0.0.0.0", "--port", "8765", "--apk", "/app/samples/banker_dropper.apk"]
