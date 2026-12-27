# The wallet as a Cloudflare Container. The context holds prebuilt linux/amd64
# files (see image.sh); nothing secret goes into the image, because state and
# settings arrive when it starts.
FROM node:22-bookworm-slim
RUN apt-get update -q && apt-get install -yq --no-install-recommends ca-certificates curl jq procps socat
COPY opt/oic /opt/oic
COPY approval-web /srv/approval-web
RUN useradd --system --home-dir /var/lib/oic --shell /usr/sbin/nologin oic && install -d -m 0700 -o oic -g oic /var/lib/oic && install -d -o oic -g oic /opt/oic/apps/console/.next/cache
# Last, so a change here uploads only this layer.
COPY wallet /opt/oic/deploy/cloudflare/wallet
USER oic
# The front door runs wallet.sh once it has put the state back.
CMD ["sleep", "infinity"]
