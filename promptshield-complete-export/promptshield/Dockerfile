FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PROMPTSHIELD_HOST=0.0.0.0
ENV PROMPTSHIELD_PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "python -m promptshield.server"]
