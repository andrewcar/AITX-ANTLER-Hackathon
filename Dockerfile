# Single-container public hosting (Fly.io / Railway / Render).
# Build from the repo root so the image includes backend/ and dashboard/.
# docker-compose still builds ./backend with backend/Dockerfile for the lab stack.
FROM python:3.12-slim

WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ /app/
COPY dashboard/ /app/dashboard/

ENV PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
