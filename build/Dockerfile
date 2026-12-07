FROM python:3.15-slim

COPY ./ /attestation_checker
WORKDIR /attestation_checker

RUN python -m pip install --upgrade pip
RUN python -m pip install -r ./build/requirements.txt

ENV FLASK_APP=index.py
CMD ["gunicorn", "--bind=0.0.0.0:8080", "--workers=1", "--access-logfile=-", "--error-logfile=-", "index:app"]
