from fastapi import APIRouter, Depends, HTTPException, UploadFile, Request
from ..models import User
from ..Schemas import user
from ..database import database
from sqlalchemy.ext.asyncio import AsyncSession
from .. import hashing
import secrets
from sqlalchemy.future import select
from ..oauth2 import get_current_user
import httpx
import requests
import json
import mimetypes
import os

router = APIRouter(tags=['User'])

# ---- Turnstile verification ----
async def verify_turnstile_token(token: str, remoteip: str = None) -> dict:
    data = {
        "secret": os.getenv("TURNSTILE_SECRET_KEY"),
        "response": token,
    }
    if remoteip:
        data["remoteip"] = remoteip
    async with httpx.AsyncClient() as client:
        response = await client.post(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=data
        )
        return response.json()

@router.post('/register')
async def new_user(
    request: Request,
    payload: user.register_user,
    db: AsyncSession = Depends(database.get_db)
):
    remote_ip = request.client.host
    result = await verify_turnstile_token(payload.cf_token, remoteip=remote_ip)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail="CAPTCHA validation failed!")
    db_result = await db.execute(
        select(User.User).filter(User.User.email == payload.email)
    )
    existing_user = db_result.scalars().first()
    if existing_user:
        raise HTTPException(
            status_code=400,
            detail="Account with this email or phone number already exists"
        )
    api_key = secrets.token_hex(32)
    registeruser = User.User(
        username=payload.username,
        email=payload.email,
        password_hash=hashing.Hash.bcrypt(payload.password),
        api_key=api_key
    )
    db.add(registeruser)
    await db.commit()
    await db.refresh(registeruser)
    return {"success": True, "message": "Account created successfully"}

@router.post("/subscribe_customer")
async def process_responses(
    payload: dict,
    db: AsyncSession = Depends(database.get_db),
    get_current_user: user.newuser = Depends(get_current_user),
):
    # ... your existing logic for subscribe_customer (keep only one version) ...
    pass

@router.post("/update-profile", status_code=200)
def update_profile(
    request: user.BusinessProfile, 
    get_current_user: user.newuser = Depends(get_current_user)
):
    # ... your existing logic for update_profile (keep only one version) ...
    pass

@router.post("/resumable-upload/")
async def resumable_upload(
    file: UploadFile,
    get_current_user: user.newuser = Depends(get_current_user)
):
    # ... your existing logic for resumable_upload ...
    pass

@router.get("/get-business-profile/")
def get_business_profile(get_current_user: user.newuser = Depends(get_current_user)):
    # ... your existing logic for get_business_profile ...
    pass
