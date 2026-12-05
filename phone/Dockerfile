FROM python:3.12-slim
RUN pip install --no-cache-dir paho-mqtt==2.1.0
WORKDIR /app
COPY phone.py .
# Kept idle by docker-compose (sleep infinity); we exec phone.py on demand.
CMD ["python", "-u", "phone.py"]
