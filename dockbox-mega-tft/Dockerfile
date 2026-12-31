FROM python:3.12-slim

WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend ./backend
COPY frontend ./frontend

WORKDIR /app/backend

ENV PORT=3000
ENV HOST_PROC=/host/proc
ENV HOST_THERMAL=/sys/class/thermal/thermal_zone0/temp
ENV SERIAL_PORT=/dev/ttyACM0
ENV SERIAL_BAUD=115200

EXPOSE 3000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "3000"]
