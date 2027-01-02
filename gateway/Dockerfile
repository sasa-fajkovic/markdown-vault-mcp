FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/state FASTMCP_HOME=/state/auth
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt
WORKDIR /app
COPY *.py ./
RUN mkdir -p /state && chown 16842:16842 /state && chmod 700 /state
USER 16842:16842
CMD ["python", "server.py"]
