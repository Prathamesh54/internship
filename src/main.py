import uvicorn

from api.endpoints import router
from core.base_app import SERVICE_NAME, app

app.include_router(router, tags=[f"{SERVICE_NAME}".capitalize()], prefix=f'/v1/{SERVICE_NAME.lower()}')

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=9090, reload=True)

