FROM python:3.12-alpine
WORKDIR /app
COPY server.py index.html /app/
ENV PORT=8080
ENV DATA_DIR=/data
ENV SELKIES_URL=http://desktop:8080
EXPOSE 8080
CMD ["python3", "server.py"]
