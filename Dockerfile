FROM python:3.13-slim-trixie AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY analyzer.py .
COPY samples/ ./samples/

# Test stage: includes pytest; never ships as the runtime image
FROM base AS test

COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests/ ./tests/

CMD ["python", "-m", "pytest", "-v"]

# Runtime stage: no pip, no pytest, non-root user
FROM base AS runtime

RUN python -m pip uninstall -y pip \
    && groupadd --system appgroup \
    && useradd --system --gid appgroup --no-create-home --shell /usr/sbin/nologin appuser

USER appuser

ENTRYPOINT ["python", "analyzer.py"]
CMD ["--input", "samples/auth.log", "--year", "2026"]