# Cirrus has no published image: it's a Cloudflare Worker. This builds one
# locally from the npm release, served by wrangler dev (workerd, local DO and
# R2 storage). Built by compose; never pushed.
FROM node:24-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /worker
COPY worker/package.json ./
RUN npm install --no-audit --no-fund && npm cache clean --force
# Stopgap: Cirrus hardcodes https://plc.directory for did:plc resolution, and
# the stack has no egress, so point it at the stack's own directory. Drop
# this once Cirrus takes a PLC URL setting.
ARG PLC_URL=http://plc:2582
RUN sed -i "s#https://plc.directory#${PLC_URL}#g" node_modules/@getcirrus/pds/dist/index.js
COPY worker/ ./
COPY entrypoint.sh /entrypoint.sh
ENV WRANGLER_SEND_METRICS=false CI=true
ENTRYPOINT ["/entrypoint.sh"]
