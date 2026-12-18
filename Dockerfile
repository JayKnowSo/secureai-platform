FROM python:3.12-slim

WORKDIR /app

# Pinned, audited runtime dependencies first (cached layer)
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Then the package itself, without re-resolving dependencies
COPY . .
RUN pip install --no-cache-dir --no-deps -e . \
    && groupadd --gid 1001 appgroup \
    && useradd --uid 1001 --gid appgroup --no-create-home appuser \
    && chown -R appuser:appgroup /app

# Least privilege: never run as root (SecureAI's own Docker scanner flags it)
USER appuser

HEALTHCHECK --interval=30s --timeout=10s CMD secureai --help > /dev/null || exit 1

# Run the report, THEN start a sleep loop to keep the container alive
CMD ["sh", "-c", "secureai report && tail -f /dev/null"]
