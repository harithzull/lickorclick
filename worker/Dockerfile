FROM mcr.microsoft.com/playwright:v1.66.1-noble AS builder

WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM mcr.microsoft.com/playwright:v1.66.1-noble

ENV NODE_ENV=production
WORKDIR /app

COPY --from=builder /app/package*.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=builder /app/dist ./dist

RUN mkdir -p /data/screenshots && chmod 755 /data/screenshots && chown -R pwuser:pwuser /app /data/screenshots

# Hardened non-root user provided by official Playwright image
USER pwuser

CMD ["node", "dist/index.js"]
