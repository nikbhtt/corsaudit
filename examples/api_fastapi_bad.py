# Example only: common FastAPI CORS mistakes that corsaudit flags.
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,  # Starlette now reflects every Origin, with cookies
    allow_methods=["*"],
    allow_headers=["*"],
)

admin = FastAPI()
admin.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https://.*example.com",  # unescaped dot, leading .*
    allow_credentials=True,
)
