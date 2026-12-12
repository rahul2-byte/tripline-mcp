# Build context: src/tripline  (docker build -t tripline/sidecar:dev -f docker/sidecar/Dockerfile src/tripline)
# Stdlib only. Run as the host uid with --cap-drop ALL and
# --sysctl net.ipv4.ip_unprivileged_port_start=0 so ports 53/80/443 bind without capabilities.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY netsidecar /app/netsidecar
USER 65534:65534
ENTRYPOINT ["python", "-m", "netsidecar.main"]
CMD ["/etc/tripline/config.json"]
