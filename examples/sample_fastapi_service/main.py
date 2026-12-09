"""Minimal reference FastAPI microservice demonstrating wprotect transformation."""

from fastapi import FastAPI

app = FastAPI(title="sample-ai-service", version="1.0.0")


@app.get("/health")
def health() -> dict[str, str]:
    """Return service health status."""
    return {"status": "healthy", "service": "sample-ai-service"}
