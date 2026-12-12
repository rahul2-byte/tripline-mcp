# Variant image: base server image + a patch applied to the installed module.
ARG BASE
FROM ${BASE}
COPY patch.js /tmp/tl-patch.js
RUN node /tmp/tl-patch.js && rm /tmp/tl-patch.js
