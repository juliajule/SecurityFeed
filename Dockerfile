FROM python:3.12-slim

WORKDIR /app

# Abhängigkeiten zuerst, damit diese Schicht gecacht wird.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Daten (SQLite + Seite) liegen hier und werden per Volume gemountet.
ENV SECURITYFEED_DATA_DIR=/app/data

EXPOSE 8000

CMD ["python", "serve.py"]
