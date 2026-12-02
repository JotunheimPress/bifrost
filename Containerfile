# jp-auth: JotunheimPress sign-in (docs/plan-auth-server.md). Built by run-podman.sh.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="jp-auth"
LABEL org.opencontainers.image.description="JotunheimPress sign-in: accounts, sessions and tokens (bifrost)"

WORKDIR /app
COPY pyproject.toml README.md ./
COPY bifrost ./bifrost
RUN pip install --no-cache-dir ".[server]" && rm -rf /app/bifrost /root/.cache

# The database's settings are mounted here (stack db add jp_auth --in jotunheim writes them);
# the signing key is made in /data/jwt on first start.
ENV JP_AUTH_SETTINGS=/run/jp-auth/jp_auth.env \
    JP_AUTH_DATA=/data \
    PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4).status != 200)"

ENTRYPOINT ["python", "-m", "bifrost.auth.server"]
CMD ["serve"]
