# check=skip=InvalidDefaultArgInFrom
ARG GATEWAY_IMAGE
FROM ${GATEWAY_IMAGE}
USER root
COPY requirements.txt /tmp/test-requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/test-requirements.txt && pip check --no-cache-dir
COPY pytest.ini conftest.py test_*.py /tests/
USER 16842:16842
