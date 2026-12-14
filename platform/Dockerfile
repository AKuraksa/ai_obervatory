FROM node:24-bookworm-slim AS build
WORKDIR /app/platform
ENV NEXT_TELEMETRY_DISABLED=1
COPY platform/package.json platform/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY platform/ ./
COPY sensor/contract.js /app/sensor/contract.js
RUN npm run build && npm prune --omit=dev --ignore-scripts --no-audit --no-fund
FROM node:24-bookworm-slim
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
COPY --from=build /app /app
RUN chmod -R u=rwX,go=rX /app
WORKDIR /app/platform
USER node
RUN test -r issuer.cjs && test -r dist/main.js
CMD ["node","dist/main.js"]
