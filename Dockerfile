# hermes-id Auth Server — self-contained image.
#
# Builds from the local source tree (the package is not published to PyPI
# yet; `pip install hermes-id[server]` would fail until it is). Once it is
# published, switch the RUN line to `pip install --no-cache-dir
# 'hermes-id[server]'` or use an ARG-based install.
FROM python:3.11-slim

WORKDIR /app

# Copy the whole source tree (pyproject + src), install from it, clean the
# build tree, and create the unprivileged runtime user — all in ONE layer
# (GitRoll MINOR: merge consecutive RUN instructions into one layer).
COPY . /app/src-tree
RUN pip install --no-cache-dir "/app/src-tree[server]" \
    && rm -rf /app/src-tree \
    && useradd --create-home --uid 10001 hermesid \
    && mkdir -p /app/identity /app/data \
    && chown -R hermesid:hermesid /app/identity /app/data

USER hermesid

VOLUME /app/identity
VOLUME /app/data

EXPOSE 9488

# TLS: mount cert/key PEMs and pass --tls-cert/--tls-key via CMD overrides.
CMD ["hermes-id", "server", "--host", "0.0.0.0", "--port", "9488", "--dir", "/app/identity", "--db", "/app/data/agent_registry.db"]
