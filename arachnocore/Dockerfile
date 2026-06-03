FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.111.0 \
    uvicorn[standard]==0.30.1 \
    pydantic==2.7.1

COPY src/ /app/

VOLUME ["/data"]

ENV AC_DB_PATH=/data/arachnocore.db
ENV AC_PORT=9001
ENV AC_API_KEY=arachno-secret-change-me

EXPOSE 9001

CMD ["python", "arachnocore.py"]
