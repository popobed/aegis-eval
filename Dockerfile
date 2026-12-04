FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/* \
    && chown 65532:65532 /app

COPY --chown=65532:65532 src/ ./src/
COPY --chown=65532:65532 runner/ ./runner/
COPY --chown=65532:65532 dashboard/ ./dashboard/
COPY --chown=65532:65532 README.md ./README.md

RUN build-essential -std=c11 -O3 -Wall -Wextra -Werror -pedantic src/aegis_eval.c -o aegis_eval \
    && ./aegis_eval --test

USER 65532:65532

CMD ["python3", "runner/live_cockpit.py"]
