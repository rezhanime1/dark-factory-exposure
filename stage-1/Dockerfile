FROM python:3.12-slim

WORKDIR /app

COPY server.py store.py validation.py /app/

RUN mkdir -p /app/data

ENV PORT=8080
ENV EXPOSURE_DB_PATH=/app/data/exposure.db

EXPOSE 8080

CMD ["python3", "-u", "/app/server.py"]
