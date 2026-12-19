FROM python:3.12-alpine
WORKDIR /app
COPY server.py index.html /app/
ENV PORT=8080
ENV DOCKER_SOCK=/var/run/docker.sock
EXPOSE 8080
CMD ["python3", "server.py"]
