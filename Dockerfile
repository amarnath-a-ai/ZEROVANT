FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ZEROVANT_BIND=0.0.0.0:8000 \
    DATABASE_PATH=/var/lib/zerovant/auditor.db

WORKDIR /srv/zerovant
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
        'libc6=2.41-12+deb13u6' 'libc-bin=2.41-12+deb13u6' \
        'passwd=1:4.17.5-0+deb13u1' 'login.defs=1:4.17.5-0+deb13u1' \
        'libzstd1=1.5.7+dfsg-1+deb13u1' \
        'libssl3t64=3.5.10-1~deb13u1' 'openssl=3.5.10-1~deb13u1' 'openssl-provider-legacy=3.5.10-1~deb13u1' \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 zerovant \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin zerovant \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/zerovant

COPY pyproject.toml README.md LICENSE THIRD_PARTY_NOTICES.md cli.py run.py ./
COPY app ./app
COPY deploy/gunicorn.conf.py deploy/requirements-container.lock deploy/wsgi.py ./deploy/
RUN python -m pip --isolated install --no-cache-dir --index-url https://pypi.org/simple \
        --force-reinstall --only-binary=:all: --require-hashes -r deploy/requirements-container.lock \
    && python -m pip --isolated install --no-cache-dir --no-index --no-deps --no-build-isolation '.[postgres]' \
    && python -m pip check \
    && python -m pip uninstall -y pip setuptools wheel \
    && rm -rf /usr/local/lib/python3.11/ensurepip \
    && find /usr -xdev -type f -perm /6000 -exec chmod a-s {} +

USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "--config", "deploy/gunicorn.conf.py", "deploy.wsgi:application"]
