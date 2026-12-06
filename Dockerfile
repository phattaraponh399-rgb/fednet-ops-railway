FROM node:24-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY . .

RUN addgroup -S fednet && adduser -S fednet -G fednet \
  && mkdir -p /app/data/evidence /app/data/private \
  && chown -R fednet:fednet /app

USER fednet
EXPOSE 3000
CMD ["node", "server.js"]
