# DomainGuard API - runs on the existing EC2 host next to the other containers.
FROM public.ecr.aws/docker/library/python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY src/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ ./
COPY scripts/replay_on_host.py ./replay/
COPY fixtures/ ./replay/fixtures/
RUN useradd --system --uid 10001 dg && chown -R dg /app
USER dg
# One worker (it also runs the daily sweep scheduler); threads for concurrent I/O-bound checks.
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--timeout", "60", "--bind", "127.0.0.1:8090", "--access-logfile", "-", "app:app"]
