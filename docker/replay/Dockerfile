# syntax=docker/dockerfile:1
# HappyLab replay-only image: `happylab replay` (happylab-probe/1), with no lab, no sudo and no network.
#
#   docker build -f docker/replay/Dockerfile -t happylab-replay .
#   docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
#       happylab-replay examples/
#
# It holds the parser, the five original dataset manifests, the scenario configuration, the probe schema
# and the three committed example runs; nothing else from the repository (see Dockerfile.dockerignore).
# It cannot run the lab or `happylab run`: those need the host kernel's netem, ifb and network namespaces
# and sudo (scripts/install.sh, make demo). This image complements install.sh; it does not replace it.
# Documented in docs/integration.md; src/tests/test_probe_docker.py checks this file statically.

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY docker/replay/requirements.txt /tmp/replay-requirements.txt
RUN pip install --no-deps -r /tmp/replay-requirements.txt \
    && pip check \
    && rm /tmp/replay-requirements.txt

RUN useradd --system --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin happylab

WORKDIR /opt/happylab
COPY src/analysis/ src/analysis/
COPY src/probe/ src/probe/
COPY src/runner/__init__.py src/runner/child_env.py src/runner/
COPY src/config/ src/config/
COPY schemas/ schemas/
COPY docs/dataset.md docs/dataset.md
COPY docs/datasets/ docs/datasets/
COPY examples/ examples/

# No PYTHONPATH or LD_LIBRARY_PATH reaches the image from the host; this one names the repository's src/.
ENV PYTHONPATH=/opt/happylab/src
USER happylab
ENTRYPOINT ["python", "/opt/happylab/src/probe/cli.py", "replay"]
