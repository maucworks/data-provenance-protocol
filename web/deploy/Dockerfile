# Dockerfile for the DPP web verification demo (mauc.nl mirror).
#
# Serves the static Vite build (web/dist/) with nginx and the full
# HTTP header set from nginx.conf. GitHub Pages stays the canonical
# deliverable named in the grant; this image is the header-capable
# mirror (WP-06). Base image pinned by digest; rebuild to update.
FROM nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10

# Build context is web/ (so dist/ is available); run:
# docker build -f deploy/Dockerfile -t dpp-web .
COPY deploy/nginx.conf deploy/security-headers.conf /etc/nginx/conf.d/
RUN rm /etc/nginx/conf.d/default.conf
COPY dist/ /usr/share/nginx/html/

EXPOSE 80
