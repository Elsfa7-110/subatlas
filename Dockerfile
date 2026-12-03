FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SUBATLAS_DATA=/data \
    SUBATLAS_WEB=/app/web

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY subatlas ./subatlas
COPY web ./web

RUN pip install --no-cache-dir .

RUN mkdir -p /data && useradd --create-home --uid 10001 subatlas && chown -R subatlas:subatlas /data /app
USER subatlas

VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"

CMD ["subatlas", "serve", "--host", "0.0.0.0", "--port", "8000"]
