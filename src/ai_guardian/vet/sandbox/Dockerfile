# AI Guardian's sandbox: where MCP servers get a trial run before you install them.
# Node 22, Python and uv to run servers; strace to watch them.
FROM node:22-bookworm-slim
COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /uvx /usr/local/bin/
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace python3 python3-venv ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && (id -u node >/dev/null 2>&1 && userdel -r node || true) \
 && useradd -m -u 1000 trial
