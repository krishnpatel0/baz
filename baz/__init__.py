import os


# LiteLLM runs python-dotenv's load_dotenv() when imported unless LITELLM_MODE is
# "PRODUCTION": a stray .env in the working directory would leak into the scan.
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
