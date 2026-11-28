FROM python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/state FASTMCP_HOME=/state/auth
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
WORKDIR /app
COPY conflicts.py files.py log_entries.py policy.py sections.py server.py vaults.py ./
RUN mkdir -p /state && chown 16842:16842 /state && chmod 700 /state
USER 16842:16842
CMD ["python", "server.py"]
