# Haystack in a container: no local Python setup needed.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY haystack_assure ./haystack_assure
COPY examples ./examples
COPY tests ./tests
COPY out/results ./out/results
RUN pip install --no-cache-dir -e . \
    && useradd --create-home --shell /bin/bash haystack \
    && mkdir -p /app/out && chown -R haystack:haystack /app/out

# Reports and audit logs are written here; mount it to keep them.
USER haystack

ENTRYPOINT ["haystack"]
CMD ["--help"]
