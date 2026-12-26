FROM golang:1.24-alpine AS build

WORKDIR /src
COPY go.mod ./
COPY . .

ARG VERSION=dev
ARG COMMIT=none
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/airghost ./cmd/airghost

FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/airghost /airghost

USER 65532:65532
EXPOSE 7878/tcp

ENTRYPOINT ["/airghost", "ui", "--listen", "0.0.0.0:7878"]
