# Variant image: base server image + a patch applied to the installed module.
ARG BASE
FROM ${BASE}
COPY patch.py /tmp/tl-patch.py
RUN /opt/srv/bin/python /tmp/tl-patch.py && rm /tmp/tl-patch.py
