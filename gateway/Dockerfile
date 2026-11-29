FROM python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/state FASTMCP_HOME=/state/auth
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt
WORKDIR /app
COPY *.py ./
RUN mkdir -p /state && chown 16842:16842 /state && chmod 700 /state
USER 16842:16842
CMD ["python", "server.py"]
