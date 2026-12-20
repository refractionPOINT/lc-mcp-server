# Use the official Go image
FROM golang:1.27.5 AS builder

# Set environment variables
ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOARCH=amd64

# Set the working directory
WORKDIR /app

# Copy go mod files and download dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy the application code
COPY . .

# Build the application
RUN go build -o lc-mcp-server ./cmd/server

# The binary is static, so the runtime image needs no toolchain or OS packages
FROM gcr.io/distroless/static-debian13:nonroot

WORKDIR /app

# The server reads these directories relative to the working directory
COPY --from=builder /app/lc-mcp-server ./
COPY --from=builder /app/configs ./configs
COPY --from=builder /app/prompts ./prompts
COPY --from=builder /app/static ./static
COPY --from=builder /app/templates ./templates

USER nonroot:nonroot

# The server runs with 4 GiB of memory. Without this the Go runtime lets garbage
# grow to as much as what is in use before it collects it, and a few large answers
# handled together pass the 4 GiB. See internal/largebody.
ENV GOMEMLIMIT=3GiB

# Expose the application port
EXPOSE 8080
ENV PORT=8080

# Start the server
CMD ["/app/lc-mcp-server"]
