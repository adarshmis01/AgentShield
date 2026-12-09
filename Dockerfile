FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=10000
WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.121.3 uvicorn==0.38.0
COPY public-service/ /app/public-service/
RUN useradd --uid 10001 --create-home agent
USER agent
EXPOSE 10000
CMD ["sh", "-c", "exec uvicorn service:app --app-dir /app/public-service --host 0.0.0.0 --port ${PORT}"]
