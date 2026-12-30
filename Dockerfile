FROM docker:cli AS docker-cli

FROM python:3.13-slim
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY log_explainer.py /app/log_explainer.py
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOG_EXPLAINER_CONFIG=/config/log_explainer.env
ENTRYPOINT ["python3", "/app/log_explainer.py"]
CMD ["--daily", "03:30"]
