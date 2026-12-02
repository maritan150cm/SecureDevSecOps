FROM python:3.11-slim

WORKDIR /workspace

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY test/ ./test/

EXPOSE 5000

CMD ["python", "app/app.py"]