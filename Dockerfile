FROM python:3.11-slim

WORKDIR /scripts

COPY detector.py .

RUN useradd -ms /bin/bash -u 10001 choreouser

USER 10001

ENTRYPOINT ["python3", "/scripts/detector.py"]
