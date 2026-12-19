FROM golang:1.24-alpine AS builder

WORKDIR /src
RUN apk add --no-cache ca-certificates git

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/lickorclick-api ./cmd/api

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 10001 appuser

WORKDIR /app
COPY --from=builder /out/lickorclick-api /app/lickorclick-api
COPY --from=builder /src/migrations /app/migrations

RUN chown -R appuser:appuser /app
USER appuser

EXPOSE 8080
ENV PORT=8080
ENV MIGRATIONS_DIR=/app/migrations

ENTRYPOINT ["/app/lickorclick-api"]
