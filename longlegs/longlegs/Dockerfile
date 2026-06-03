FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    procps iproute2 findutils \
    && apt-get clean

WORKDIR /app
COPY longlegs.py /app/

VOLUME ["/data"]

ENV ARACHNOCORE_URL=http://widowmind-arachnocore:9001
ENV ARACHNOCORE_KEY=wm-arachno-tower2-2026
ENV LONGLEGS_HOST=tower2
ENV SCAN_INTERVAL=30
ENV BASELINE_PATH=/data/longlegs_baseline.json
ENV LOG_LEVEL=INFO

CMD ["python", "-u", "longlegs.py"]
