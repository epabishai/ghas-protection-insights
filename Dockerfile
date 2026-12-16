FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends gh && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
COPY .wheelhouse/ /wheelhouse/
ARG USE_WHEELHOUSE=0
RUN --mount=type=bind,source=.,target=/build-context \
    if [ "$USE_WHEELHOUSE" = "1" ]; then \
        pip install --no-cache-dir --no-index \
            --find-links=/build-context/.wheelhouse-linux -r requirements.txt; \
    else \
        pip install --no-cache-dir -r requirements.txt; \
    fi
COPY core.py app.py dashboard.py inventory.py push_protection.py ./
COPY pages ./pages
RUN useradd -m app && mkdir data && chown app:app data
USER app
EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0"]
