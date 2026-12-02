# Stage 1: build the UI.
FROM node:24-alpine AS build
WORKDIR /ui
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
# The role only decides which controls are shown. No token is given to the build: the proxy
# adds it when the container runs, so no image ever contains one.
ARG PALANTIR_UI_ROLE=read
ENV PALANTIR_UI_ROLE=$PALANTIR_UI_ROLE PALANTIR_AUTH_MODE=none
RUN npm run build

# Stage 2: serve the built files (configuration: deploy/Caddyfile.ui).
FROM caddy:2-alpine
COPY --from=build /ui/dist /srv
