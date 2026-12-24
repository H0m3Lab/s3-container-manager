# s3helper image for Unraid. The versitygw binary (admin CLI only) comes from the SAME pinned Versity image the stack runs.
ARG VERSITY=docker.io/versity/versitygw@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158
FROM ${VERSITY} AS vgw
FROM python:3.12-alpine
RUN apk add --no-cache openssh-server tini \
 && adduser -D -u 1600 -s /bin/sh s3h && sed -i 's/^s3h:!:/s3h:*:/' /etc/shadow \
 && mkdir -p /app /state /config /statfs && chown 1600:1600 /state
COPY --from=vgw /usr/local/bin/versitygw /usr/local/bin/versitygw
COPY s3helper.py /app/s3helper.py
RUN chmod 0555 /app/s3helper.py && python3 -m py_compile /app/s3helper.py && /usr/local/bin/versitygw --version
USER 1600
ENTRYPOINT ["/sbin/tini", "--", "python3", "/app/s3helper.py", "--run"]
