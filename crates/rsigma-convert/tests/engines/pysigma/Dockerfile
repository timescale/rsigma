# pySigma's TextQueryTestBackend, the reference for rsigma's `test` backend.
# Dependencies are pinned with hashes in requirements.txt, generated from
# requirements.in with:
#   uv pip compile --generate-hashes --python-version 3.13 requirements.in -o requirements.txt
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt
COPY convert.py /usr/local/bin/convert.py
ENTRYPOINT ["python", "/usr/local/bin/convert.py"]
