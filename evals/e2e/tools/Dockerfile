# Shell-route tools for the real-world test: psql's companions and the Prisma
# CLI, with one throwaway Prisma project per test database (/app/<database>).
# The agent runs them with `docker exec`, so nothing touches the host.
FROM node:22-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g prisma@6.19.3 \
 && npm cache clean --force
COPY schema.prisma /template/prisma/schema.prisma
RUN for db in app_w0 app_w1 app_w2 app_w3 app_w4 app_w5; do \
      mkdir -p /app/$db/prisma \
      && cp /template/prisma/schema.prisma /app/$db/prisma/ \
      && echo "DATABASE_URL=postgresql://app:app-test-only@db:5432/$db?schema=public" > /app/$db/.env; \
    done \
 && cd /app/app_w0 && prisma --version
CMD ["sleep", "infinity"]
