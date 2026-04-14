# Xsscaner Docker Deployment Guide

## Quick Start

### 1. Build and Run with Docker Compose (Recommended)

```bash
# Start the service
docker-compose up -d --build

# Check status
docker-compose ps

# View logs
docker-compose logs -f

# Stop the service
docker-compose down
```

### 2. Manual Docker Commands

```bash
# Build the image
docker build -t xsscaner:latest .

# Create required directories
mkdir -p scan_results logs

# Run the container
docker run -d \
  -p 8000:8000 \
  -v $(pwd)/scan_results:/app/scan_results \
  -v $(pwd)/logs:/app/logs \
  --name xsscaner-api \
  xsscaner:latest

# Check logs
docker logs xsscaner-api
```

## API Usage

Once running, the API will be available at:
- **API Base URL**: http://localhost:8000
- **Documentation**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/health

### Basic Scan Examples

```bash
# Start a URL scan
curl -X POST "http://localhost:8000/scan/url?target_url=https://example.com&crawl=true&level=2"

# Check scan status (replace SCAN_ID with actual ID)
curl "http://localhost:8000/scan/status/SCAN_ID"

# Get scan results
curl "http://localhost:8000/scan/results/SCAN_ID"
```

## CLI Mode

You can also run scans directly using the CLI:

```bash
# Run CLI scan with Docker
docker run --rm \
  -v $(pwd)/scan_results:/app/scan_results \
  xsscaner:latest \
  python Xsscaner.py -u https://example.com

# Interactive CLI
docker run -it --rm \
  -v $(pwd)/scan_results:/app/scan_results \
  xsscaner:latest \
  bash
```

## File Structure

```
.
├── Dockerfile              # Production-ready container
├── docker-compose.yml      # Service orchestration
├── api_server.py           # FastAPI REST API
├── Xsscaner.py            # CLI scanner tool
├── scan_results/          # Scan outputs (mounted volume)
├── logs/                  # Application logs (mounted volume)
├── XSStrike/              # XSStrike tool
└── dalfox/                # Dalfox binary
```

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `API_HOST` | `0.0.0.0` | API server host |
| `API_PORT` | `8000` | API server port |
| `LOG_LEVEL` | `INFO` | Logging level |

## Troubleshooting

### Container won't start
```bash
# Check container logs
docker logs xsscaner-api

# Check system resources
docker system df
```

### Port already in use
```bash
# Use different port
docker run -p 8001:8000 ... xsscaner:latest

# Or stop conflicting service
sudo lsof -ti:8000 | xargs sudo kill -9
```

### Permission issues
```bash
# Fix scan_results directory permissions
sudo chown -R $USER:$USER scan_results logs
```

## Production Deployment

For production use with Nginx reverse proxy:

```bash
# Start with production profile
docker-compose --profile production up -d
```

This includes:
- Nginx reverse proxy on port 80
- Automatic SSL/TLS termination (configure nginx.conf)
- Health checks and automatic restarts
- Proper logging and monitoring