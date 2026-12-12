from fastapi import FastAPI

app = FastAPI(
    title="Web Security Auditor",
    description="Evidence-based web security assessment platform.",
    version="0.1.0",
)


@app.get("/api/v1/health", tags=["System"])
def health_check() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": "web-security-auditor",
        "version": "0.1.0",
    }

