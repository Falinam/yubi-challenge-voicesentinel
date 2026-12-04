# Replace version tag with verified immutable digest before final submission.
FROM python:3.13.5-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY src src
COPY tests tests
COPY samples samples
RUN chown -R 65534:65534 /app
USER 65534:65534
CMD ["python", "-m", "src.evaluate"]
