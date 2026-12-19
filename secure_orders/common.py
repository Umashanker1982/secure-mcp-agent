from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
ISSUER = "https://auth.northwind.example"     # placeholder identity provider
AUDIENCE = "orders-mcp"
SERVER_URL = "http://127.0.0.1:8765/mcp"
