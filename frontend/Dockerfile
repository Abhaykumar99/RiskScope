# RiskScope frontend image — multi-stage: Node build -> Nginx static serve
# Pinned bases (ARCHITECTURE §2.4): React 18 + TS + Tailwind, Vite build;
# nginx:1.27-alpine to serve the built SPA (ARCHITECTURE §6.1).

# ---- Build stage -----------------------------------------------------------
FROM node:24-alpine AS build
WORKDIR /app

# Install deps first (layer cache). `npm ci` requires package-lock.json —
# the frontend worker must commit one; if it uses yarn/pnpm instead, this
# stage must be changed to match (flagged in the infra report).
COPY package.json package-lock.json ./
RUN npm ci

COPY . ./

# VITE_API_URL is baked into the bundle at build time. Default "/api/v1"
# (same-origin; the edge nginx proxies /api/ to the API). It must include
# the /v1 — the client calls `${VITE_API_URL}/auth/...` (src/api/client.ts).
ARG VITE_API_URL=/api/v1
ENV VITE_API_URL=$VITE_API_URL

RUN npm run build

# ---- Runtime stage ---------------------------------------------------------
FROM nginx:1.27-alpine AS runtime
# dist/ is the Vite build output (ARCHITECTURE §3.1: src/, public/).
COPY --from=build /app/dist /usr/share/nginx/html
# SPA fallback (try_files -> /index.html), gzip, cache headers.
# Security headers are set by the edge proxy (docker/nginx.conf), not
# here, so the browser never sees them twice.
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
