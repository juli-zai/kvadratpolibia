import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import quote, urlsplit
import pytest
from fastapi.testclient import TestClient
import kersach
 
 
def kanon(dannye):
    if not dannye:
        return ""
    return "&".join(f"{quote(str(k), safe='')}={quote(str(dannye[k]), safe='')}" for k in sorted(dannye))
 
 
def podpisat(api_key, user_id, metod, url, dannye=None, ts=None, nonce=None):
    razbor = urlsplit(url)
    ts = str(int(time.time())) if ts is None else str(ts)
    nonce = secrets.token_hex(16) if nonce is None else nonce
    stroka = "\n".join([metod.upper(), razbor.path, razbor.query, ts, nonce, kanon(dannye)])
    sig = hmac.new(api_key.encode(), stroka.encode(), hashlib.sha256).hexdigest()
    return {"authtoken": sig, "x-user-id": str(user_id), "x-timestamp": ts, "x-nonce": nonce}
 
 
class PodpisKlient(TestClient):
    # если в headers есть маркер x-podpisat (его ставит zag), запрос подписывается автоматически
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.id_po_klyuchu = {}
 
    def request(self, method, url, **kwargs):
        zag = dict(kwargs.get("headers") or {})
        dannye = kwargs.get("json")
        if "x-podpisat" in zag:
            zag.pop("x-podpisat")
            api_key = zag.pop("authtoken")
            zag.update(podpisat(api_key, self.id_po_klyuchu.get(api_key, 0), method, url, dannye))
        if dannye is not None:
            kwargs.pop("json")
            kwargs["content"] = json.dumps(dannye, ensure_ascii=False).encode("utf-8")
            zag["Content-Type"] = "application/json"
        kwargs["headers"] = zag
        otv = super().request(method, url, **kwargs)
        if url in ("/register", "/auto") and otv.status_code == 200:
            telo = otv.json()
            self.id_po_klyuchu[telo["api_key"]] = telo["id"]
        return otv
 
 
 
@pytest.fixture
def kl(tmp_path, monkeypatch):
    polz_hran = kersach.hranil(str(tmp_path / "user.json"))
    istor_hran = kersach.hranil_ist(str(tmp_path / "histor.json"))
    monkeypatch.setattr(kersach, "hran_users", polz_hran)
    monkeypatch.setattr(kersach, "hran_ist", istor_hran)
    monkeypatch.setattr(kersach, "serv_podpis", kersach.podpis(polz_hran))
    with PodpisKlient(kersach.app) as klient:
        yield klient
 
@pytest.fixture
def token(kl):
    otv = kl.post("/register", json={"username": "anya", "password": "parol123"})
    assert otv.status_code == 200
    return otv.json()["api_key"]
 
def zag(token):
    return {"authtoken": token, "x-podpisat": "1"}
 
def test_registraciya_novogo_polzovatelya(kl):
    otv = kl.post("/register", json={"username": "anya", "password": "parol123"})
    assert otv.status_code == 200
    telo = otv.json()
    assert telo["status"] == 200
    assert re.fullmatch(r"[0-9a-f]{64}", telo["api_key"])
    assert telo["token"] == telo["api_key"]
    polz = kersach.hran_users.zagruz()
    assert len(polz) == 1
    assert polz[0]["username"] == "anya"
    assert polz[0]["password_hash"] == hashlib.sha256("parol123".encode()).hexdigest()
    assert polz[0]["password_hash"] != "parol123"
 
def test_registraciya_s_zanyatym_loginom(kl, token):
    do = kersach.hran_users.zagruz()
    otv = kl.post("/register", json={"username": "anya", "password": "drugoy"})
    assert otv.status_code == 400
    assert kersach.hran_users.zagruz() == do
 
 
@pytest.mark.parametrize("dannye", [{}, {"username": "kot"}, {"password": "parol123"}])
def test_registraciya_s_nepolnymi_dannymi(kl, dannye):
    assert kl.post("/register", json=dannye).status_code == 422
 
 
def test_avtorizaciya_s_vernymi_dannymi(kl, token):
    otv = kl.post("/auto", json={"username": "anya", "password": "parol123"})
    assert otv.status_code == 200
    assert re.fullmatch(r"[0-9a-f]{64}", otv.json()["api_key"])
    assert otv.json()["api_key"] != token
 
 
def test_avtorizaciya_s_nevernym_parolem(kl, token):
    assert kl.post("/auto", json={"username": "anya", "password": "ne tot"}).status_code == 401
 
 
def test_avtorizaciya_s_neizvestnym_polzovatelem(kl):
    assert kl.post("/auto", json={"username": "nikto", "password": "parol123"}).status_code == 404
 
 
def test_smena_parola(kl, token):
    otv = kl.patch("/password", headers=zag(token), json={"old_password": "parol123", "new_password": "novyy123"})
    assert otv.status_code == 200
    assert kl.post("/auto", json={"username": "anya", "password": "parol123"}).status_code == 401
    assert kl.post("/auto", json={"username": "anya", "password": "novyy123"}).status_code == 200
 
 
def test_registraciya_s_pustymi_dannymi(kl):
    otv = kl.post("/register", json={"username": "", "password": ""})
    assert otv.status_code == 400
    assert kersach.hran_users.zagruz() == []
 
 
def test_smena_parola_nevernyj_staryj_i_pustoj_novyj(kl, token):
    otv = kl.patch("/password", headers=zag(token), json={"old_password": "ne tot", "new_password": "x1"})
    assert otv.status_code == 401
    otv = kl.patch("/password", headers=zag(token), json={"old_password": "parol123", "new_password": ""})
    assert otv.status_code == 400
    assert kl.patch("/password", json={"old_password": "parol123", "new_password": "x1"}).status_code == 401
 
def test_polzovatel_i_kvadrat(kl, token):
    otv = kl.get("/me", headers=zag(token))
    assert otv.status_code == 200
    assert otv.json()["username"] == "anya"
    otv = kl.get("/square", headers=zag(token))
    assert otv.status_code == 200
    assert otv.json()["size"] == "6x6"
    assert len(otv.json()["alphabet"]) == 36
    assert ["".join(r) for r in otv.json()["square"]] == ["АБВГДЕ", "ЁЖЗИЙК", "ЛМНОПР", "СТУФХЦ", "ЧШЩЪЫЬ", "ЭЮЯ012"]
 
 
def test_dostup_bez_tokena_i_s_nevernym_tokenom(kl, token):
    assert kl.get("/me").status_code == 401
    assert kl.get("/me", headers=zag("0" * 64)).status_code == 401
 
 
def test_staryj_token_posle_avtorizacii(kl, token):
    nov = kl.post("/auto", json={"username": "anya", "password": "parol123"}).json()["api_key"]
    assert kl.get("/me", headers=zag(token)).status_code == 401
    assert kl.get("/me", headers=zag(nov)).status_code == 200
 
 
def test_shifrovanie_slova(kl, token):
    otv = kl.post("/encrypt", headers=zag(token), json={"tekst": "АНЯ"})
    assert otv.status_code == 200
    telo = otv.json()
    assert telo["zashifrovannyj_tekst"] == "11 33 63"
    assert len(telo["square"]) == 6
    ist = kl.get("/history", headers=zag(token)).json()["history"][0]
    assert ist["type"] == "shifrovanie"
    assert ist["input"] == "АНЯ"
    assert ist["output"] == "11 33 63"
 
 
def test_shifrovanie_probel_i_registr(kl, token):
    otv = kl.post("/encrypt", headers=zag(token), json={"tekst": "привет аня"})
    assert otv.status_code == 200
    assert otv.json()["zashifrovannyj_tekst"] == "35 36 24 13 16 42 00 11 33 63"
 
def test_shifrovanie_yo_i_cifry(kl, token):
    otv = kl.post("/encrypt", headers=zag(token), json={"tekst": "Ё012"})
    assert otv.status_code == 200
    assert otv.json()["zashifrovannyj_tekst"] == "21 64 65 66"
 
@pytest.mark.parametrize("tekst", ["АНЯ!", "HELLO", "АБ3"])
def test_shifrovanie_simvol_vne_alfavita(kl, token, tekst):
    assert kl.post("/encrypt", headers=zag(token), json={"tekst": tekst}).status_code == 400
    assert kl.get("/history", headers=zag(token)).json()["total"] == 0
 
def test_shifrovanie_pustoj_tekst(kl, token):
    assert kl.post("/encrypt", headers=zag(token), json={"tekst": ""}).status_code == 400
    assert kl.get("/history", headers=zag(token)).json()["total"] == 0
 
def test_shifrovanie_dlinnyj_tekst_i_probely(kl, token):
    otv = kl.post("/encrypt", headers=zag(token), json={"tekst": "А" * 1000})
    assert otv.status_code == 200
    assert otv.json()["zashifrovannyj_tekst"] == " ".join(["11"] * 1000)
    otv = kl.post("/encrypt", headers=zag(token), json={"tekst": "   "})
    assert otv.status_code == 200
    assert otv.json()["zashifrovannyj_tekst"] == "00 00 00"
 
def test_deshifrovanie(kl, token):
    otv = kl.post("/decrypt", headers=zag(token), json={"posled": "35 36 24 13 16 42"})
    assert otv.status_code == 200
    assert otv.json()["rasshifrovannyj_tekst"] == "ПРИВЕТ"
    assert len(otv.json()["rasshifrovannyj_tekst"]) == 6
    otv = kl.post("/decrypt", headers=zag(token), json={"posled": "35 36 24 13 16 42 00 11 33 63"})
    assert otv.json()["rasshifrovannyj_tekst"] == "ПРИВЕТ АНЯ"
    ist = kl.get("/history", headers=zag(token)).json()["history"]
    assert [z["type"] for z in ist] == ["rasshifrovanie", "rasshifrovanie"]
 
def test_krugovaya_proverka(kl, token):
    tekst = "привет аня"
    shifr = kl.post("/encrypt", headers=zag(token), json={"tekst": tekst}).json()["zashifrovannyj_tekst"]
    otv = kl.post("/decrypt", headers=zag(token), json={"posled": shifr})
    assert otv.status_code == 200
    assert otv.json()["rasshifrovannyj_tekst"] == tekst.upper()
 
 
@pytest.mark.parametrize("posled", ["123", "1 2", "1a 35", "АБ", "a1"])
def test_deshifrovanie_nevernyj_format(kl, token, posled):
    assert kl.post("/decrypt", headers=zag(token), json={"posled": posled}).status_code == 400
    assert kl.get("/history", headers=zag(token)).json()["total"] == 0
 
 
 
@pytest.mark.parametrize("posled", ["70", "07", "17"])
def test_deshifrovanie_koordinaty_vne_kvadrata(kl, token, posled):
    assert kl.post("/decrypt", headers=zag(token), json={"posled": posled}).status_code == 400
 
@pytest.mark.parametrize("posled,ozh", [("11", "А"), ("66", "2")])
def test_deshifrovanie_ugly_kvadrata(kl, token, posled, ozh):
    otv = kl.post("/decrypt", headers=zag(token), json={"posled": posled})
    assert otv.status_code == 200
    assert otv.json()["rasshifrovannyj_tekst"] == ozh
 
def test_deshifrovanie_pustaya_posledovatelnost(kl, token):
    otv = kl.post("/decrypt", headers=zag(token), json={"posled": ""})
    assert otv.status_code == 400
    assert kl.get("/history", headers=zag(token)).json()["total"] == 0
 
def test_istoriya_zapis_po_id(kl, token):
    kl.post("/encrypt", headers=zag(token), json={"tekst": "АНЯ"})
    kl.post("/decrypt", headers=zag(token), json={"posled": "11"})
    otv = kl.get("/history", headers=zag(token))
    assert otv.status_code == 200
    assert otv.json()["total"] == 2
    id_zap = otv.json()["history"][0]["id"]
    otv = kl.get(f"/history/{id_zap}", headers=zag(token))
    assert otv.status_code == 200
    assert otv.json()["zapis"]["id"] == id_zap
    assert kl.get("/history/99999", headers=zag(token)).status_code == 404
    assert kl.get("/history/abc", headers=zag(token)).status_code == 422
 
def test_izmenenie_zapisi(kl, token):
    kl.post("/encrypt", headers=zag(token), json={"tekst": "АНЯ"})
    zap = kl.get("/history", headers=zag(token)).json()["history"][0]
    otv = kl.patch(f"/history/{zap['id']}", headers=zag(token), json={"output": "привет аня"})
    assert otv.status_code == 200
    assert otv.json()["zapis"]["output"] == "привет аня"
    assert otv.json()["zapis"]["input"] == "АНЯ"
    assert kl.get(f"/history/{zap['id']}", headers=zag(token)).json()["zapis"]["output"] == "привет аня"
    assert kl.patch(f"/history/{zap['id']}", headers=zag(token), json={}).status_code == 400
    assert kl.patch("/history/99999", headers=zag(token), json={"input": "кот"}).status_code == 404
 
 
def test_udalenie_zapisi(kl, token):
    kl.post("/encrypt", headers=zag(token), json={"tekst": "АНЯ"})
    kl.post("/encrypt", headers=zag(token), json={"tekst": "КОТ"})
    zap = kl.get("/history", headers=zag(token)).json()["history"][0]
    otv = kl.delete(f"/history/{zap['id']}", headers=zag(token))
    assert otv.status_code == 200
    assert kl.get(f"/history/{zap['id']}", headers=zag(token)).status_code == 404
    assert kl.delete(f"/history/{zap['id']}", headers=zag(token)).status_code == 404
    assert kl.get("/history", headers=zag(token)).json()["total"] == 1
 
def test_izolyaciya_istorii(kl, token):
    token2 = kl.post("/register", json={"username": "anya2", "password": "parol456"}).json()["api_key"]
    kl.post("/encrypt", headers=zag(token), json={"tekst": "АНЯ"})
    id_zap = kl.get("/history", headers=zag(token)).json()["history"][0]["id"]
    assert kl.get("/history", headers=zag(token2)).json()["total"] == 0
    assert kl.get(f"/history/{id_zap}", headers=zag(token2)).status_code == 404
    assert kl.patch(f"/history/{id_zap}", headers=zag(token2), json={"input": "кот"}).status_code == 404
    assert kl.delete(f"/history/{id_zap}", headers=zag(token2)).status_code == 404
    otv = kl.get(f"/history/{id_zap}", headers=zag(token))
    assert otv.status_code == 200
    assert otv.json()["zapis"]["input"] == "АНЯ"
 
 
def test_zagolovok_ne_soderzhit_api_key(kl, token):
    zag_podp = podpisat(token, 1, "GET", "/me")
    assert token not in zag_podp.values()
    assert re.fullmatch(r"[0-9a-f]{64}", zag_podp["authtoken"])
    assert zag_podp["authtoken"] != token
 
 
def test_syroj_api_key_kak_authtoken_ne_prohodit(kl, token):
    zag_syroj = {"authtoken": token, "x-user-id": "1", "x-timestamp": str(int(time.time())), "x-nonce": secrets.token_hex(16)}
    assert kl.get("/me", headers=zag_syroj).status_code == 401
 
 
def test_replay_togo_zhe_zaprosa(kl, token):
    zag_podp = podpisat(token, 1, "GET", "/me")
    assert kl.get("/me", headers=zag_podp).status_code == 200
    assert kl.get("/me", headers=zag_podp).status_code == 401
 
 
def test_nonce_ispolzovan_s_drugoj_podpisyu(kl, token):
    nonce = secrets.token_hex(16)
    assert kl.get("/me", headers=podpisat(token, 1, "GET", "/me", nonce=nonce)).status_code == 200
    assert kl.get("/square", headers=podpisat(token, 1, "GET", "/square", nonce=nonce)).status_code == 401
 
 
@pytest.mark.parametrize("sdvig", [-301, 301, -3600, 3600])
def test_timestamp_vne_okna(kl, token, sdvig):
    zag_podp = podpisat(token, 1, "GET", "/me", ts=int(time.time()) + sdvig)
    assert kl.get("/me", headers=zag_podp).status_code == 401
 
 
def test_timestamp_v_okne(kl, token):
    zag_podp = podpisat(token, 1, "GET", "/me", ts=int(time.time()) - 200)
    assert kl.get("/me", headers=zag_podp).status_code == 200
 
 
def test_podmena_tela(kl, token):
    telo = {"tekst": "АНЯ"}
    zag_podp = podpisat(token, 1, "POST", "/encrypt", telo)
    otv = kl.post("/encrypt", headers=zag_podp, json={"tekst": "КОТ"})
    assert otv.status_code == 401
    assert kl.get("/history", headers=zag(token)).json()["total"] == 0
 
 
def test_podpis_ne_perenositsya_na_drugoj_endpoint(kl, token):
    zag_podp = podpisat(token, 1, "GET", "/me")
    assert kl.get("/square", headers=zag_podp).status_code == 401
 
 
def test_podpis_ne_perenositsya_na_drugoj_metod(kl, token):
    kl.post("/encrypt", headers=zag(token), json={"tekst": "АНЯ"})
    zag_podp = podpisat(token, 1, "GET", "/history/1")
    assert kl.delete("/history/1", headers=zag_podp).status_code == 401
    assert kl.get("/history", headers=zag(token)).json()["total"] == 1
 
 
def test_podpis_chuzhim_klyuchom_i_chuzhoj_id(kl, token):
    token2 = kl.post("/register", json={"username": "anya2", "password": "parol456"}).json()["api_key"]
    assert kl.get("/me", headers=podpisat(token2, 1, "GET", "/me")).status_code == 401
    assert kl.get("/me", headers=podpisat(token, 2, "GET", "/me")).status_code == 401
    assert kl.get("/me", headers=podpisat(token2, 2, "GET", "/me")).json()["username"] == "anya2"
 
 
@pytest.mark.parametrize("ubrat", ["authtoken", "x-user-id", "x-timestamp", "x-nonce"])
def test_ne_hvataet_zagolovka(kl, token, ubrat):
    zag_podp = podpisat(token, 1, "GET", "/me")
    zag_podp.pop(ubrat)
    assert kl.get("/me", headers=zag_podp).status_code == 401
 
 
@pytest.mark.parametrize("zagolovki", [
    {"x-user-id": "abc"}, {"x-timestamp": "ne chislo"}, {"x-nonce": "short"},
    {"authtoken": "zzzz"}])
def test_musor_v_zagolovkah_ne_daet_500(kl, token, zagolovki):
    zag_podp = podpisat(token, 1, "GET", "/me")
    zag_podp.update(zagolovki)
    assert kl.get("/me", headers=zag_podp).status_code == 401
 
 
def test_oshibki_ne_soderzhat_api_key_i_parol(kl, token):
    paroli = "parol123"
    for otv in (
        kl.get("/me"),
        kl.get("/me", headers=zag("0" * 64)),
        kl.get("/me", headers=podpisat(token, 1, "GET", "/me", ts=1)),
        kl.post("/register", json={"username": "kot"}),
        kl.post("/register", json={"password": paroli}),
        kl.post("/auto", json={"username": "anya", "password": "ne tot"}),
    ):
        assert otv.status_code in (401, 422)
        assert token not in otv.text
        assert paroli not in otv.text
        assert "input" not in otv.text
 
def test_oshibka_422_ne_vozvrashchaet_vvedennye_dannye(kl):
    otv = kl.post("/register", json={"password": "sekret-parol"})
    assert otv.status_code == 422
    assert "sekret-parol" not in otv.text
 
 
def test_registraciya_i_avtorizaciya_vozvrashchayut_id(kl, token):
    assert kl.post("/auto", json={"username": "anya", "password": "parol123"}).json()["id"] == 1