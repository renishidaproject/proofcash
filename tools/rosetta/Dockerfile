# ProofCash Coinbase Rosetta Universal Container
# Standards Compliant: Rosetta API v1.4.14
# Target Architecture: x86_64 / arm64

FROM node:20-alpine

LABEL maintainer="Ren Ishida <renishida@proton.me>"
LABEL description="Official ProofCash Coinbase Rosetta API Implementation"
LABEL version="1.4.14"

WORKDIR /app

# Copy server code
COPY rosetta_server.js /app/rosetta_server.js

# Expose Rosetta API port and P2P mesh port
EXPOSE 8080
EXPOSE 8333

ENV ROSETTA_PORT=8080
ENV NETWORK=mainnet
ENV NODE_RPC_URL=http://127.0.0.1:8332

# Healthcheck validating /network/list responds with HTTP 200
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget --quiet --tries=1 --spider http://127.0.0.1:8080/network/list || exit 1

CMD ["node", "/app/rosetta_server.js"]
