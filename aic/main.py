"""ASGI entrypoint: uvicorn aic.main:app"""

from aic.api import create_app

app = create_app()
