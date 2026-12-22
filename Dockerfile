FROM python:3.12-slim
WORKDIR /app
ENV HOST=0.0.0.0 PORT=5000 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY templates ./templates
COPY static ./static
RUN useradd --uid 10001 --create-home appuser && chown appuser:appuser /app
USER appuser
EXPOSE 5000
CMD ["python", "app.py"]