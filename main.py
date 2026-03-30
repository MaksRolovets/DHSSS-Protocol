import secrets
import hashlib
import hmac
import time
import base64
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import psutil

app = FastAPI(title="DH-SS-Salt Server (оптимизированный)")

# ====================== НАСТРОЙКИ ======================
PBKDF2_ITER = 10000          # ← 10000 = быстро (~60 мс), 100000 = как в статье
K = b'supersecretprekey1234567890abcdef'

P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CA77A3F9A8D6B0A5D1E7C4C3C3F8E4B8D3C8D0E5A0B5C7A7E0F2E8F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF", 16)
G = 2

def get_memory_mb():
    return psutil.Process().memory_info().rss / (1024 * 1024)

def pbkdf2(key: bytes, salt: bytes) -> bytes:
    start = time.perf_counter()
    res = hashlib.pbkdf2_hmac('sha256', key, salt, PBKDF2_ITER, dklen=32)
    print(f"   ⏱️  PBKDF2 (сервер): {(time.perf_counter() - start)*1000:.2f} мс")
    return res

def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()

class InitRequest(BaseModel):
    salt_b64: str
    A_b64: str
    M_A_b64: str

@app.post("/auth/init")
async def auth_init(req: InitRequest):
    total_start = time.perf_counter()
    mem_start = get_memory_mb()

    salt = base64.b64decode(req.salt_b64)
    A_bytes = base64.b64decode(req.A_b64)
    M_A = base64.b64decode(req.M_A_b64)

    s = pbkdf2(K, salt)

    if not hmac.compare_digest(M_A, hmac_sha256(s, A_bytes)):
        raise HTTPException(401, "MAC mismatch — MITM!")

    b_start = time.perf_counter()
    b = secrets.randbelow(P - 2) + 1
    B = pow(G, b, P)
    B_bytes = B.to_bytes((B.bit_length() + 7) // 8, 'big')
    print(f"   ⏱️  DH B generation: {(time.perf_counter() - b_start)*1000:.2f} мс")

    M_B = hmac_sha256(s, B_bytes)

    total_time = (time.perf_counter() - total_start) * 1000
    mem_used = get_memory_mb() - mem_start

    print(f"✅ Сервер завершён за {total_time:.2f} мс | Память: +{mem_used:.2f} МБ")

    return {
        "B_b64": base64.b64encode(B_bytes).decode(),
        "M_B_b64": base64.b64encode(M_B).decode()
    }

if __name__ == "__main__":
    import uvicorn
    print(f"🚀 Сервер запущен (PBKDF2_ITER = {PBKDF2_ITER})")
    uvicorn.run(app, host="127.0.0.1", port=8000)