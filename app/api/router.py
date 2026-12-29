"""Central API router registry."""

from fastapi import APIRouter

from app.api.analyzer_router import router as analyzer_router
from app.api.discovery_router import router as discovery_router
from app.api.facebook_router import router as facebook_router
from app.api.image_router import router as image_router
from app.api.intelligence_router import router as intelligence_router
from app.api.linkedin_router import compat_router as linkedin_compat_router
from app.api.linkedin_router import router as linkedin_router
from app.api.mobile_router import router as mobile_router
from app.api.system_router import router as system_router

api_router = APIRouter()
api_router.include_router(system_router)
api_router.include_router(linkedin_router)
api_router.include_router(linkedin_compat_router)
api_router.include_router(facebook_router)
api_router.include_router(analyzer_router)
api_router.include_router(intelligence_router)
api_router.include_router(discovery_router)
api_router.include_router(image_router)
api_router.include_router(mobile_router)
