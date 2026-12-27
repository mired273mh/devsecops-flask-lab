FROM python:3.12.16-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/app/data/lab.db

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY run.py .

RUN mkdir -p /app/data

EXPOSE 5000

# [VULN-07] Container chạy dưới quyền root (không khai báo USER non-root) & thiếu HEALTHCHECK (CWE-250)
# [VULN-03] Chạy bằng Flask development server (debug=True) thay cho WSGI server an toàn
CMD ["python", "run.py"]
