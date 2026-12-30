FROM python:3.12-slim
WORKDIR /app
COPY mcpguard.py proxy.py http_proxy.py bench.py ./
COPY examples/policy.json /app/policy.json
EXPOSE 8765
# HTTP proxy by default; override the command for the CLI or stdio proxy.
CMD ["python3", "http_proxy.py", "--host", "0.0.0.0", "--port", "8765", "--policy", "/app/policy.json"]
