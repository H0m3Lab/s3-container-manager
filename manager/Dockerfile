# S3 Container Manager - small, stdlib-only Python service + OpenSSH client. Runs unprivileged (uid 10001).
ARG BASE=python:3.12-alpine
FROM ${BASE}
RUN apk upgrade --no-cache && apk add --no-cache openssh-client-default && adduser -D -u 10001 s3mgr && mkdir -p /data /config && chown s3mgr /data
COPY manager.py bucketcopy.py /app/
USER 10001
HEALTHCHECK --interval=60s --timeout=10s --start-period=20s CMD ["python3", "-c", "import json,os,urllib.request as u; c=json.load(open(os.environ.get('S3MGR_CONFIG','/config/manager.json'))); u.urlopen('http://127.0.0.1:%d/health' % int(c.get('port',8090)), timeout=8)"]
ENTRYPOINT ["python3", "-u", "/app/manager.py"]
