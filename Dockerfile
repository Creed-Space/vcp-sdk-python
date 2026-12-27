# Container image for the VCP MCP server (Streamable HTTP).
#
# Built for hosted deployment (Smithery, Render). Local MCP clients
# should use stdio instead — `pip install "vcp-sdk[mcp]"` and run `vcp-mcp`,
# no container needed.
FROM python:3.12-slim

WORKDIR /app

# Copy package metadata first and install runtime dependencies with checksum-verified uv
# so application-code edits reuse the cached dependency layer.
COPY pyproject.toml README.md LICENSE ./
RUN python3 -c "import hashlib, os, platform, subprocess, tarfile, tempfile, urllib.request; \
arch = platform.machine(); \
url = 'https://github.com/astral-sh/uv/releases/download/0.13.13/uv-x86_64-unknown-linux-gnu.tar.gz'; \
sha = 'f5721ccf97321af0b405ca7d615a830a332848e3dfb293bcd93e95c829ab37a9'; \
(lambda: ( \
  (d := tempfile.mkdtemp()), \
  (p := os.path.join(d, 'uv.tgz')), \
  urllib.request.urlretrieve(url, p), \
  (actual := hashlib.sha256(open(p, 'rb').read()).hexdigest()), \
  actual == sha or (_ for _ in ()).throw(SystemExit(f'uv sha256 mismatch: {actual}')), \
  tarfile.open(p, 'r:gz').extractall(d), \
  os.replace(os.path.join(d, 'uv-x86_64-unknown-linux-gnu', 'uv'), '/usr/local/bin/uv') \
))() if arch in ('x86_64', 'amd64') else None" && \
    if [ -x /usr/local/bin/uv ]; then \
      uv pip install --system --no-cache 'mcp>=1.8,<2'; \
    else \
      pip install --no-cache-dir 'mcp>=1.8,<2'; \
    fi

# Copy package sources after dependency installation so edits skip dependency resolution.
COPY src ./src
RUN if [ -x /usr/local/bin/uv ]; then \
      uv pip install --system --no-cache --no-deps . && rm -f /usr/local/bin/uv; \
    else \
      pip install --no-cache-dir --no-deps .; \
    fi

# vcp-mcp has no authentication. This image opts out of its "no unauthenticated
# non-loopback bind" guard because it is deployed either behind a gateway that
# handles client auth (Smithery) or, via render.yaml, as an intentionally
# public, unauthenticated, stateless compute endpoint. In the public case put a
# rate limit / WAF in front: the exposure is abuse of paid compute, not data.
# Set ONLY here — anyone running vcp-mcp directly keeps the guard and has to
# make that choice deliberately.
ENV VCP_MCP_ALLOW_INSECURE_HTTP=true

# The platform injects $PORT at runtime; expose a sensible default for local runs.
ENV PORT=8080
EXPOSE 8080

# Pure compute needs no privileges: run as an unprivileged user.
RUN useradd --system --no-create-home vcp
USER vcp

# sh -c (not JSON exec form) so ${PORT} expands at runtime; `exec` replaces the
# shell so signals reach the server directly.
ENTRYPOINT ["sh", "-c", "exec vcp-mcp --transport http --host 0.0.0.0 --port ${PORT:-8080}"]
