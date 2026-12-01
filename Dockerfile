FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ZEROVANT_BIND=0.0.0.0:8000 \
    DATABASE_PATH=/var/lib/zerovant/auditor.db

WORKDIR /srv/zerovant
RUN groupadd --gid 10001 zerovant \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin zerovant \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/zerovant

COPY pyproject.toml README.md LICENSE THIRD_PARTY_NOTICES.md cli.py run.py ./
COPY app ./app
COPY deploy/gunicorn.conf.py deploy/requirements-bootstrap.txt deploy/requirements-wsgi.txt deploy/wsgi.py ./deploy/
RUN python -m pip --isolated install --no-cache-dir --index-url https://pypi.org/simple -r deploy/requirements-bootstrap.txt \
    && python -m pip --isolated install --no-cache-dir --index-url https://pypi.org/simple '.[postgres]' -r deploy/requirements-wsgi.txt

USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "--config", "deploy/gunicorn.conf.py", "deploy.wsgi:application"]
