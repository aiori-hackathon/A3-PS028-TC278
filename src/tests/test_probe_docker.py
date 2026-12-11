"""docker/replay/: the replay-only image stays pinned, small and in step with the code. Static only.

Docker is never run here: these tests read the Dockerfile, its .dockerignore and requirements file. The
image was built and its replay output compared byte for byte with the host's (docs/integration.md).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOCKER = REPO / "docker" / "replay"
DOCKERFILE = (DOCKER / "Dockerfile").read_text(encoding="utf-8")
IGNORE = [ln.strip() for ln in (DOCKER / "Dockerfile.dockerignore").read_text().splitlines()
          if ln.strip() and not ln.startswith("#")]
SRC = REPO / "src"


def copies() -> list[tuple[list[str], str]]:
    """(sources, destination) of every COPY instruction."""
    out = []
    for ln in DOCKERFILE.splitlines():
        if ln.startswith("COPY "):
            parts = ln.split()[1:]
            out.append((parts[:-1], parts[-1]))
    return out


def pins(path: Path) -> dict[str, str]:
    out = {}
    for ln in path.read_text().splitlines():
        ln = ln.split("#", 1)[0].strip()
        if ln:
            name, sep, version = ln.partition("==")
            assert sep, f"{path.name}: {ln!r} is not pinned with =="
            out[name.lower()] = version
    return out


def test_base_image_is_python_3_12_slim_pinned_by_digest():
    froms = [ln for ln in DOCKERFILE.splitlines() if ln.startswith("FROM ")]
    assert len(froms) == 1
    assert re.fullmatch(r"FROM python:3\.12-slim@sha256:[0-9a-f]{64}", froms[0]), froms[0]


def test_packages_are_pinned_installed_without_dependencies_and_match_requirements_txt():
    image = pins(DOCKER / "requirements.txt")
    project = pins(REPO / "requirements.txt")
    assert set(image) == {"dnslib", "narwhals", "packaging", "plotly", "pyyaml"}
    for name, version in image.items():
        assert name in project, f"{name} is pinned in the image but not in requirements.txt"
        assert version == project[name], f"{name}: image {version}, requirements.txt {project[name]}"
    assert "pip install --no-deps -r /tmp/replay-requirements.txt" in DOCKERFILE
    assert "pip check" in DOCKERFILE


def test_entry_point_is_replay_only_as_a_non_root_user():
    assert DOCKERFILE.splitlines()[-1] == 'ENTRYPOINT ["python", "/opt/happylab/src/probe/cli.py", "replay"]'
    assert re.search(r"^USER happylab$", DOCKERFILE, re.M)
    assert "sudo" not in DOCKERFILE.replace("no sudo", "").replace("and sudo (", "")
    for word in ("--privileged", "NET_ADMIN", "SYS_ADMIN", "tcpdump", "iproute2", "EXPOSE"):
        assert word not in DOCKERFILE, word


def test_build_context_is_an_allowlist_that_covers_every_copy():
    assert IGNORE[0] == "*"
    allowed = {ln[1:] for ln in IGNORE if ln.startswith("!")}
    for sources, _ in copies():
        for s in sources:
            assert s in allowed, f"COPY {s} is excluded from the build context"
    for forbidden in ("data/", "captures/", ".venv", "deck/", "web/", "scripts/"):
        assert not any(a.startswith(forbidden) for a in allowed), forbidden


def _module_file(name: str) -> Path | None:
    p = SRC.joinpath(*name.split("."))
    for cand in (p.with_suffix(".py"), p / "__init__.py"):
        if cand.is_file():
            return cand
    return None


def test_every_repository_module_replay_imports_is_copied_into_the_image():
    """The import closure of probe.cli within src/ must lie inside the COPY sources."""
    copied = [s for sources, dest in copies() for s in sources if dest.startswith("src/")]
    seen: set[Path] = set()
    todo = [SRC / "probe" / "cli.py"]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            for n in names:
                mf = _module_file(n)
                if mf is not None:
                    todo.append(mf)
    rel = sorted(str(f.relative_to(REPO)) for f in seen)
    for r in rel:
        assert any(r == c or (c.endswith("/") and r.startswith(c)) for c in copied), f"{r} is not in the image"
    assert "src/runner/child_env.py" in rel and "src/analysis/summarise.py" in rel


def test_replay_needs_the_manifests_and_config_and_the_image_has_them():
    copied = {s for sources, _ in copies() for s in sources}
    assert {"docs/dataset.md", "docs/datasets/", "src/config/", "schemas/", "examples/"} <= copied


def test_integration_doc_has_the_build_and_run_commands():
    text = (REPO / "docs" / "integration.md").read_text(encoding="utf-8")
    assert "docker build -f docker/replay/Dockerfile -t happylab-replay ." in text
    assert ("docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \\\n"
            "    happylab-replay examples/") in text
    for needed in ("netem", "ifb", "namespaces", "--privileged", "NET_ADMIN", "SYS_ADMIN", "install.sh"):
        assert needed in text, needed
