import os
from dotenv import load_dotenv
load_dotenv()

APP_NAME = os.getenv("APP_NAME", "TrustKey")
SECRET_KEY = os.getenv("SECRET_KEY", "development-only-change-me")
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./trustkey.db")
RP_ID = os.getenv("RP_ID", "localhost")
RP_NAME = os.getenv("RP_NAME", "TrustKey Local")
ORIGIN = os.getenv("ORIGIN", "http://localhost:8000")
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "8"))
