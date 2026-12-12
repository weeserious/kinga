# Static binary on a distroless base: no shell, no package manager, non-root.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/kinga ./cmd/kinga

# Country lookups, done offline. DB-IP publishes a free country database
# each month (CC BY 4.0); early in a month this month's may not be out yet.
FROM alpine:3.21 AS geo
RUN set -e; for m in "$(date +%Y-%m)" "$(date -d "@$(( $(date +%s) - 2678400 ))" +%Y-%m)"; do \
      if wget -q -O /tmp/c.mmdb.gz "https://download.db-ip.com/free/dbip-country-lite-$m.mmdb.gz"; then \
        gunzip -c /tmp/c.mmdb.gz > /country.mmdb && exit 0; fi; done; \
    echo "no DB-IP database; countries will be blank"; touch /country.mmdb

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/kinga /kinga
COPY --from=geo /country.mmdb /geo/country.mmdb
EXPOSE 8080
ENTRYPOINT ["/kinga"]
