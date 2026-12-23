FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home appuser && mkdir /app/data && chown appuser:appuser /app/data
COPY surfacescope ./surfacescope
USER appuser
ENV SURFACESCOPE_DB=/app/data/surface.db
EXPOSE 8000
CMD ["uvicorn","surfacescope.app:create_app","--factory","--host","0.0.0.0","--port","8000"]
