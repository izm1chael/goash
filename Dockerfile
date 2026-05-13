# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/goash ./cmd/goash

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/goash /goash
EXPOSE 8080
ENV GOASH_LISTEN=0.0.0.0:8080
USER nonroot:nonroot
ENTRYPOINT ["/goash"]
