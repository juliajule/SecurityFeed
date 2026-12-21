FROM python:3.12-slim

WORKDIR /app

# Zeitzone (für Tagesfilter und den täglichen Abruf).
ENV TZ=Europe/Berlin
RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/*

# Abhängigkeiten zuerst, damit diese Schicht gecacht wird.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Daten (SQLite + Seite) liegen hier und werden per Volume gemountet.
ENV SECURITYFEED_DATA_DIR=/app/data

EXPOSE 8000

CMD ["python", "serve.py"]
