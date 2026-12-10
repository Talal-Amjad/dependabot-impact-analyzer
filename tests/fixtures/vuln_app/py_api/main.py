from fastapi import FastAPI, Depends
from typing import Annotated
from app.deps import get_current_user, require_admin

app = FastAPI()
CurrentUser = Annotated[dict, Depends(get_current_user)]
AdminUser = Annotated[dict, Depends(require_admin)]

@app.get("/me")
def me(user: CurrentUser): return user

@app.get("/admin/stats")
def stats(user: CurrentUser): return {"n": 1}

@app.get("/admin/export")
def export(): return "all data"

@app.get("/admin/ok")
def admin_ok(user: AdminUser): return {}

@app.get("/documents/{doc_id}")
def get_doc(doc_id: int, user: CurrentUser): return db.get(doc_id)

@app.post("/webhooks/payments")
def hook(payload: dict): return {}
