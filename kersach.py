from typing import Optional
from fastapi import FastAPI, HTTPException, Header, Depends, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel
from datetime import datetime
from urllib.parse import quote
import hashlib
import secrets
import json
import os
import re
import time
import threading
import hmac
import uvicorn
 
app = FastAPI(title="Квадрат Полибия")
alfavit = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ012"
base_dir = os.path.dirname(os.path.abspath(__file__))
 
OKNO_SEK = 300
NONCE_RE = re.compile(r"^[A-Za-z0-9_\-]{16,64}$")
 
 
@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    ostalos = [{"loc": e.get("loc"), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": ostalos})
 
 
class hranil:
    def __init__(self, imya_faila):
        self.imya_faila = os.path.join(base_dir, imya_faila)
    def zagruz(self):
        if not os.path.exists(self.imya_faila):
            return []
        with open(self.imya_faila, 'r', encoding='utf-8') as f:
            soderzh = f.read().strip()
            if not soderzh:
                return []
            return json.loads(soderzh)
    def sohr(self, dannye):
        with open(self.imya_faila, 'w', encoding='utf-8') as f:
            json.dump(dannye, f, ensure_ascii=False, indent=4)
 
class hranil_ist(hranil):
    def nov_id(self, ist):
        return max((z["id"] for z in ist), default=0) + 1
 
class podpis:
    def __init__(self, hran_users):
        self.hran_users = hran_users
        self.ispolz_nonce = {}        
        self.lock = threading.Lock()
 
    def prover_token(self, token):
        if not token:
            return None
        polzovateli = self.hran_users.zagruz()
        for polzovatel in polzovateli:
            if hmac.compare_digest(polzovatel["api_key"], token):
                return polzovatel
        return None
 
    def kanon_telo(self, telo):
        if not telo:
            return ""
        try:
            dannye = json.loads(telo)
        except ValueError:
            return None
        if not isinstance(dannye, dict):
            return None
        pary = []
        for k in sorted(dannye):
            v = dannye[k]
            if isinstance(v, bool):
                v = "true" if v else "false"
            elif v is None:
                v = "null"
            elif isinstance(v, (dict, list)):
                v = json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            else:
                v = str(v)
            pary.append(f"{quote(str(k), safe='')}={quote(v, safe='')}")
        return "&".join(pary)
 
    def vychislit(self, api_key, stroka):
        return hmac.new(api_key.encode("utf-8"), stroka.encode("utf-8"), hashlib.sha256).hexdigest()
 
    def prover_podpis(self, user_id, authtoken, timestamp, nonce, metod, put, query, telo):
        if not (user_id and authtoken and timestamp and nonce):
            return None
        if not NONCE_RE.match(nonce):
            return None
        try:
            ts = int(timestamp)
            uid = int(user_id)
        except ValueError:
            return None
        seychas = int(time.time())
        if abs(seychas - ts) > OKNO_SEK:
            return None
        kanon = self.kanon_telo(telo)
        if kanon is None:
            return None
        polzovatel = None
        for u in self.hran_users.zagruz():
            if u["id"] == uid:
                polzovatel = u
                break
        if not polzovatel:
            return None
        stroka = "\n".join([metod.upper(), put, query, str(ts), nonce, kanon])
        ozhid = self.vychislit(polzovatel["api_key"], stroka)
        if not hmac.compare_digest(ozhid.encode("ascii"), authtoken.encode("utf-8")):
            return None
        with self.lock:
            for k in [k for k, exp in self.ispolz_nonce.items() if exp < seychas]:
                del self.ispolz_nonce[k]
            if (uid, nonce) in self.ispolz_nonce:
                return None
            self.ispolz_nonce[(uid, nonce)] = seychas + 2 * OKNO_SEK
        return polzovatel
 
class kvadrat_polibiya:
    def __init__(self, alfavit):
        self.alfavit = alfavit
        self.kvadrat = self.sobrat()
    def sobrat(self):
        return [list(self.alfavit[i * 6:(i + 1) * 6]) for i in range(6)]
    def koordinaty(self, char):
        for i, ryad in enumerate(self.kvadrat):
            for j, yach in enumerate(ryad):
                if yach == char:
                    return (i + 1, j + 1)
        return None
 
hran_users = hranil("user.json")
hran_ist = hranil_ist("histor.json")
 
serv_podpis = podpis(hran_users)
tablica = kvadrat_polibiya(alfavit)
 
async def poluch_auth(request: Request, authtoken: Optional[str] = Header(None), x_user_id: Optional[str] = Header(None),
                      x_timestamp: Optional[str] = Header(None), x_nonce: Optional[str] = Header(None)):
    telo = await request.body()
    polzovatel = serv_podpis.prover_podpis(
        x_user_id, authtoken, x_timestamp, x_nonce,
        request.method, request.url.path, request.url.query, telo)
    if not polzovatel:
        raise HTTPException(status_code=401, detail="неверная подпись")
    return polzovatel
 
class model_reg(BaseModel):
    username: str
    password: str
 
class model_vhod(BaseModel):
    username: str
    password: str
 
 
class model_parol(BaseModel):
    old_password: str
    new_password: str
 
 
class model_shifr(BaseModel):
    tekst: str
 
class model_rashifr(BaseModel):
    posled: str
 
class model_izm_ist(BaseModel):
    input: Optional[str] = None
    output: Optional[str] = None
 
 
 
@app.post("/register")
def registr(dannye: model_reg):
    if not dannye.username.strip() or not dannye.password.strip():
        raise HTTPException(status_code=400, detail="логин и пароль не могут быть пустыми" )
    polzovateli = hran_users.zagruz()
    for polzovatel in polzovateli:
        if polzovatel["username"] == dannye.username:
            raise HTTPException(status_code=400, detail="пользователь существует")
    id_user = max((u["id"] for u in polzovateli), default=0) + 1
    api_key = secrets.token_hex(32)
    nov_user = {
        "id": id_user,
        "username": dannye.username,
        "password_hash": hashlib.sha256(dannye.password.encode()).hexdigest(),
        "api_key": api_key}
    polzovateli.append(nov_user)
    hran_users.sohr(polzovateli)
    return {"status": 200,
        "message": "регистрация прошла успешно",
        "id": id_user,
        "token": api_key,
        "api_key": api_key
    }
 
 
@app.post("/auto")
def vhod(dannye: model_vhod):
    polzovateli = hran_users.zagruz()
    polzovatel = None
    for u in polzovateli:
        if u["username"] == dannye.username:
            polzovatel = u
            break
    if not polzovatel:
        raise HTTPException(
            status_code=404, detail="пользователя нет")
    hash_parol = hashlib.sha256(dannye.password.encode()).hexdigest()
    if not hmac.compare_digest(polzovatel["password_hash"], hash_parol ):
        raise HTTPException( status_code=401, detail="неверный пароль")
    nov_token = secrets.token_hex(32)
    polzovatel["api_key"] = nov_token
    hran_users.sohr(polzovateli)
    return {
        "status": 200,
        "message": "успешная авторизация",
        "id": polzovatel["id"],
        "token": nov_token,
        "api_key": nov_token
    }
 
@app.patch("/password")
def smena_parol(dannye: model_parol, polzovatel: dict = Depends(poluch_auth)):
    hash_star = hashlib.sha256(dannye.old_password.encode()).hexdigest()
    if not hmac.compare_digest(polzovatel["password_hash"], hash_star):
        raise HTTPException(status_code = 401, detail = " неверный старый пароль")
    if not dannye.new_password:
        raise HTTPException(status_code = 400, detail = "новый пароль не может быть пустым")
    polzovateli = hran_users.zagruz()
    for polz in polzovateli:
        if polz["id"] == polzovatel["id"]:
            polz["password_hash"] = hashlib.sha256(dannye.new_password.encode()).hexdigest()
            break
    hran_users.sohr(polzovateli)
    return {"status": 200, "message": "пароль изменен"}
 
@app.get("/me")
def poluch_user(polzovatel: dict = Depends(poluch_auth)):
    return {"status": 200, "id": polzovatel["id"], "username": polzovatel["username"]}
 
 
@app.get("/square")
def poluch_kvadrat(polzovatel: dict = Depends(poluch_auth)):
    return {"status": 200, "square": tablica.kvadrat, "size": "6x6", "alphabet": alfavit}
 
 
@app.post("/encrypt")
def shifrovat(dannye: model_shifr, polzovatel: dict = Depends(poluch_auth)):
    kvadrat = tablica.kvadrat
    if not dannye.tekst:
        raise HTTPException(status_code=400, detail="теест не может быть пустым")
    tekst = dannye.tekst.upper()
    shifr = []
    for simv in tekst:
        if simv == " ":
            shifr.append("00")
            continue
        koord = tablica.koordinaty(simv)
        if not koord:
            raise HTTPException(status_code = 400, detail = f"символа: '{simv}' нет в алфавите")
        shifr.append(f"{koord[0]}{koord[1]}")
    
    rez = " ".join(shifr)
    ist = hran_ist.zagruz()
    zap = {"id": hran_ist.nov_id(ist),
        "user_id": polzovatel["id"],
        "type": "shifrovanie",
        "input": dannye.tekst,
        "output": rez,
        "vremya": datetime.now().isoformat()}
    ist.append(zap)
    hran_ist.sohr(ist)
    return {"status": 200 ,"zashifrovannyj_tekst": rez, "square": kvadrat}
 
 
@app.post("/decrypt")
def rashifrovat(dannye: model_rashifr, polzovatel: dict = Depends(poluch_auth)):
    if not dannye.posled.strip():
        raise HTTPException(status_code=400, detail="п оследовательность для расшифрования не может быть пустой")
    kvadrat = tablica.kvadrat
    pary = dannye.posled.split()
    rashifr = []
    for para in pary:
        if len(para) != 2 or not para.isdigit():
            raise HTTPException(status_code=400, detail=f"неверный формат: '{para}'")
        if para == "00":
            rashifr.append(" ")
            continue
        ryad = int(para[0]) - 1
        kol = int(para[1]) - 1
        if not (0 <= ryad < 6 and 0 <= kol < 6):
            raise HTTPException(status_code = 400, detail=f"нет таких кординат: '{para}'")
        rashifr.append(kvadrat[ryad][kol])
 
    rez = "".join(rashifr)
    ist = hran_ist.zagruz()
 
    zap = {
        "id": hran_ist.nov_id(ist),
        "user_id": polzovatel["id"],
        "type": "rasshifrovanie",
        "input": dannye.posled,
        "output": rez,
        "vremya": datetime.now().isoformat() }
    ist.append(zap)
    hran_ist.sohr(ist)
    return {"status": 200, "rasshifrovannyj_tekst": rez}
 
 
@app.get("/history")
def poluch_ist(polzovatel: dict = Depends(poluch_auth)):
    ist = hran_ist.zagruz()
    istoriya_polzovatelya = [z for z in ist if z["user_id"] == polzovatel["id"]]
    return {"status": 200, "history": istoriya_polzovatelya, "total": len(istoriya_polzovatelya)}
 
 
 
@app.get("/history/{id_zapisi}")
def poluch_zapis(id_zapisi: int, polzovatel: dict = Depends(poluch_auth)):
    ist = hran_ist.zagruz()
    for zap in ist:
        if (zap["id"] == id_zapisi and zap["user_id"] == polzovatel["id"]):
            return {"status": 200, "zapis": zap}
    raise HTTPException(status_code = 404, detail ="нет такой записи")
 
@app.patch("/history/{id_zapisi}")
def izm_zapis(id_zapisi: int, dannye: model_izm_ist, polzovatel: dict = Depends(poluch_auth)):
    if dannye.input is None and dannye.output is None:
        raise HTTPException(status_code=400, detail = "не чего обновлять")
    ist = hran_ist.zagruz()
    for zap in ist:
        if (zap["id"] == id_zapisi and zap["user_id"] == polzovatel["id"]):
            if dannye.input is not None:
                zap["input"] = dannye.input
            if dannye.output is not None:
                zap["output"] = dannye.output
            hran_ist.sohr(ist)
            return {"status": 200, "message": "запись обновлена", "zapis": zap}
    raise HTTPException(status_code=404, detail="нет такой запииси")
 
@app.delete("/history/{id_zapisi}")
def udal_zapis(id_zapisi: int, polzovatel: dict = Depends(poluch_auth)):
    ist = hran_ist.zagruz()
    novaya_istoriya = [z for z in ist if not (z["id"] == id_zapisi and z["user_id"] == polzovatel["id"])]
    if len(novaya_istoriya) == len(ist):
        raise HTTPException(status_code = 404, detail = "нет такой записи")
    hran_ist.sohr(novaya_istoriya)
    return {"status": 200, "message": "запись удалена"}
 
if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)