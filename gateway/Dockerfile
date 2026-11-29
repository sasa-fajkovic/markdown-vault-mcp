FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/state FASTMCP_HOME=/state/auth
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt
WORKDIR /app
COPY conflicts.py files.py log_entries.py local_auth.py oauth_limits.py owner_portal.py private_owner.py policy.py sections.py server.py vaults.py ./
RUN mkdir -p /state && chown 16842:16842 /state && chmod 700 /state
USER 16842:16842
CMD ["python", "server.py"]
