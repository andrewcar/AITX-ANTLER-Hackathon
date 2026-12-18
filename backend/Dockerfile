FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# Bind 0.0.0.0 so the API is reachable from other machines on the LAN
# (the laptop running the extension), not just localhost.
# PaaS hosts inject PORT; docker-compose still publishes 8000.
EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
