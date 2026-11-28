FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY fleet_server.py .
RUN useradd -m app && mkdir /data && chown app /data
USER app
ENV TG_HOST=0.0.0.0 TG_TRUST_PROXY=1 TG_DB=/data/fleet.db
VOLUME /data
EXPOSE 8000
CMD ["python", "fleet_server.py"]
