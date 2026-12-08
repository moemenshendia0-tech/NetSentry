FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements-api.lock.txt .
RUN pip install --no-cache-dir --no-deps -r requirements-api.lock.txt

COPY api ./api
COPY schemas ./schemas

# Run unprivileged. The analysis store bind mount must be writable by UID 10001
# (DrvFs mounts are permissive; on a Linux host the operator must chown it).
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin netsentry
USER 10001:10001

EXPOSE 8000
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
