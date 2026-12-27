# The archived reference Postgres MCP server (its Docker Hub image is gone).
# Built locally so the test runs it only inside Docker.
FROM node:22-alpine
RUN npm install -g @modelcontextprotocol/server-postgres@0.6.2 && npm cache clean --force
ENTRYPOINT ["mcp-server-postgres"]
