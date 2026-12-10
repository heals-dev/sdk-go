# Built from the sdk-go repository root:
#   docker build -f examples/checkout/Dockerfile -t heals/checkout:dev .
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /checkout ./examples/checkout

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /checkout /checkout
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/checkout"]
