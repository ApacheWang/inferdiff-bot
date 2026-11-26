FROM python:3.12-slim

WORKDIR /app
RUN python -m pip install --no-cache-dir --no-deps "inferdiff>=0.1.1" \
    && mkdir /data \
    && chown 10001:10001 /data
COPY app/ app/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    INFERDIFF_DATA_DIR=/data \
    FEISHU_HOST=0.0.0.0
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "-m", "app.main"]
