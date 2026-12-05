FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SATAE_DB_PATH=/app/data/satae.db

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN python -m pip install --upgrade pip && python -m pip install -r requirements.txt

COPY . .

RUN mkdir -p /app/data /app/artifacts/models /app/artifacts/metrics /app/artifacts/plots \
    && useradd --create-home --uid 10001 satae \
    && chown -R satae:satae /app
USER satae

EXPOSE 8501 8000

# The default command runs the Streamlit UI. Override it with:
#   docker run ... uvicorn api:app --host 0.0.0.0 --port 8000
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]
