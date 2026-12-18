# The reference gate as a container. Run it anywhere that can serve HTTPS on your domain.
FROM node:24.24.0-alpine
WORKDIR /app
# The lockfile is tracked: `npm ci` installs exactly what it pins, from a clean clone.
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts && npm rebuild
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev
ENV PORT=8080
ENV GATE_DATA_DIR=/app/data
VOLUME ["/app/data"]
EXPOSE 8080
CMD ["node", "dist/server.js"]
