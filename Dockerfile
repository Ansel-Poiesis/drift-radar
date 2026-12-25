# Multi-stage slim CI container for DriftRadar v2.3 (AST + Z3 SMT, no Office/Web bloat)
FROM python:3.11-slim AS builder

WORKDIR /src
RUN pip install --no-cache-dir --upgrade pip setuptools wheel build
COPY pyproject.toml LICENSE README.md ./
COPY drift_radar ./drift_radar
RUN python -m build --no-isolation --wheel --outdir /wheels

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash driftradar

COPY --from=builder /wheels/*.whl /tmp/
RUN WHL=$(ls /tmp/*.whl | head -n 1) \
    && pip install --no-cache-dir "${WHL}[ci]" \
    && rm -rf /tmp/*.whl

USER driftradar
WORKDIR /workspace

ENTRYPOINT ["drift-radar"]
CMD ["--help"]
