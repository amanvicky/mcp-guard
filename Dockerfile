FROM python:3.12-slim
WORKDIR /app
COPY mcpguard.py proxy.py http_proxy.py bench.py ./
COPY examples/policy.json /app/policy.json
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8765/health')" || exit 1
# HTTP proxy by default; override the command for the CLI or stdio proxy.
#   docker run --rm mcp-guard python3 mcpguard.py --sample injection-refund
CMD ["python3", "http_proxy.py", "--host", "0.0.0.0", "--port", "8765", "--policy", "/app/policy.json"]
