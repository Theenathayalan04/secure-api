from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt
import requests
import uvicorn

app = FastAPI()
security = HTTPBearer()

# 🔹 AUTH0 CONFIG (your correct values)
AUTH0_DOMAIN = "dev-0qeti821xhcmegti.us.auth0.com"
API_AUDIENCE = "https://appian-api"
ALGORITHMS = ["RS256"]

# 🔹 JWKS (public keys)
JWKS_URL = f"https://{AUTH0_DOMAIN}/.well-known/jwks.json"
jwks = requests.get(JWKS_URL).json()

# 🔹 Fake database (real-world simulation)
FAKE_DB ={
    "wmpN5bRYzU6UzmQAjr89as7fqB8T6u54": {
        "balance": 5000,
        "currency": "INR",
        "transactions": [
            {"id": 1, "amount": -200, "desc": "Groceries"},
            {"id": 2, "amount": 1500, "desc": "Salary"},
            {"id": 3, "amount": -100, "desc": "Transport"},
        ]
    }
}


# 🔐 Token validation function
def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials

    try:
        unverified_header = jwt.get_unverified_header(token)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token header")

    rsa_key = {}
    for key in jwks.get("keys", []):
        if key["kid"] == unverified_header["kid"]:
            rsa_key = {
                "kty": key["kty"],
                "kid": key["kid"],
                "use": key["use"],
                "n": key["n"],
                "e": key["e"],
            }

    if not rsa_key:
        raise HTTPException(status_code=401, detail="Key not found")

    try:
        payload = jwt.decode(
            token,
            rsa_key,
            algorithms=ALGORITHMS,
            audience=API_AUDIENCE,
            issuer=f"https://{AUTH0_DOMAIN}/",
        )
        return payload

    except Exception as e:
        raise HTTPException(status_code=401, detail=str(e))


# 🧪 Health check
@app.get("/")
def home():
    return {"status": "API is running"}


# 🔐 Basic secure endpoint
@app.get("/secure-data")
def secure_data(payload=Depends(verify_token)):
    return {
        "message": "Access granted",
        "claims": payload
    }


# 🔥 REAL BUSINESS API
@app.get("/accounts")
def get_accounts(payload=Depends(verify_token)):
    client_id = payload.get("azp")  # who is calling

    data = FAKE_DB.get(client_id)

    if not data:
        return {
            "error": "No data for this client",
            "client_id_from_token": client_id,
            "available_clients_in_db": list(FAKE_DB.keys())
        }

    return {
        "client_id": client_id,
        "account": data
    }

# 🚀 Run directly
if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)