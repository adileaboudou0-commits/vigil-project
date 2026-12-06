"""API Vigil v1 (FastAPI). Lancer : uvicorn app.main:app --reload"""
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from . import engine

app = FastAPI(title="Vigil API", version="0.1.0", docs_url="/docs")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'none'",
    })
    return resp


class TextIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


def _run(fn, value: str) -> dict:
    try:
        return fn(value).to_dict()
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/analyze/message")
def message(body: TextIn):
    return _run(engine.analyze_message, body.text)


@app.post("/v1/analyze/url")
def url(body: TextIn):
    return _run(engine.analyze_url, body.text)


@app.post("/v1/analyze/phone")
def phone(body: TextIn):
    return _run(engine.analyze_phone, body.text)
