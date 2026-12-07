import requests
import hmac
import hashlib
import json
import time
import secrets
from urllib.parse import quote, urlsplit
 
ADRES = "http://127.0.0.1:8000"
 
class Klient:
    def __init__(self, adres):
        self.adres = adres
        self.token = None
        self.username = None
        self.user_id = None
 
    def kanon_telo(self, dannye):
        if not dannye:
            return ""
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
 
    def zagolovki(self, metod="GET", put="/", dannye=None):
        if self.token and self.user_id is not None:
            razbor = urlsplit(put)
            timestamp = str(int(time.time()))
            nonce = secrets.token_hex(16)
            stroka = "\n".join([metod.upper(), razbor.path, razbor.query,
                                timestamp, nonce, self.kanon_telo(dannye)])
            podpis = hmac.new(self.token.encode("utf-8"), stroka.encode("utf-8"),
                              hashlib.sha256).hexdigest()
            return {"authtoken": podpis, "x-user-id": str(self.user_id),
                    "x-timestamp": timestamp, "x-nonce": nonce}
        return {}
 
    def zapros_bez_tokena(self, metod, put, dannye=None):
        return self._otpravit(metod, put, dannye, {})
 
    def zapros_s_tokenom(self, metod, put, dannye=None):
        if not self.token:
            print("сначала зарегистрируйтесь или выполните вход")
            return None
        return self._otpravit(metod, put, dannye, self.zagolovki(metod, put, dannye))
 
    def _otpravit(self, metod, put, dannye, zagolovki):
        try:
            otvet = requests.request(metod, self.adres + put, json=dannye, headers=zagolovki, timeout=10)
        except requests.exceptions.RequestException:
            print("нет связи с сервером, проверьте что kersach.py запущен")
            return None
        try:
            telo = otvet.json()
        except ValueError:
            print("сервер вернул ответ не в формате json")
            return None
        if otvet.status_code != 200:
            print(f"ошибка {otvet.status_code}: {telo.get('detail', telo)}")
            return None
        return telo
 
    def registraciya(self, username, password):
        telo = self.zapros_bez_tokena("POST", "/register", {"username": username, "password": password})
        if telo:
            self.token = telo["api_key"]
            self.user_id = telo["id"]
            self.username = username
            print("регистрация прошла успешно, вход выполнен")
        return telo
 
    def avtorizaciya(self, username, password):
        telo = self.zapros_bez_tokena("POST", "/auto", {"username": username, "password": password})
        if telo:
            self.token = telo["api_key"]
            self.user_id = telo["id"]
            self.username = username
            print("успешная автоизация")
        return telo
 
    def vyhod(self):
        self.token = None
        self.user_id = None
        self.username = None
        print("вы вышли из системы")
 
    def smena_parola(self, old_password, new_password):
        telo = self.zapros_s_tokenom("PATCH", "/password",
            {"old_password": old_password, "new_password": new_password})
        if telo:
            print(telo["message"])
        return telo
 
    def ya(self):
        telo = self.zapros_s_tokenom("GET", "/me")
        if telo:
            print(f"id: {telo['id']}, логин: {telo['username']}")
        return telo
 
    def kvadrat(self):
        return self.zapros_s_tokenom("GET", "/square")
 
    def shifrovanie(self, tekst):
        return self.zapros_s_tokenom("POST", "/encrypt", {"tekst": tekst})
 
    def rasshifrovanie(self, posled):
        return self.zapros_s_tokenom( "POST", "/decrypt", {"posled": posled})
 
    def istoriya(self):
        return self.zapros_s_tokenom("GET", "/history")
 
    def zapis(self, id_zapisi):
        return self.zapros_s_tokenom("GET", f"/history/{id_zapisi}")
 
    def obnovit_zapis(self, id_zapisi, input=None, output=None):
        dannye = {}
        if input is not None:
            dannye["input"] = input
        if output is not None:
            dannye["output"] = output
        return self.zapros_s_tokenom("PATCH", f"/history/{id_zapisi}", dannye)
 
    def udalit_zapis(self, id_zapisi):
        return self.zapros_s_tokenom("DELETE", f"/history/{id_zapisi}")
 
 
def pechat_kvadrat(square):
    print("\n    " + "  ".join(str(i + 1) for i in range(len(square))))
    for i, ryad in enumerate(square):
        print(f"{i + 1} | " + "  ".join(ryad))
 
 
def pechat_zapis(zapis):
    print(f"запись id: {zapis['id']}")
    print(f"тип: {zapis['type']}")
    print(f"время: {zapis['vremya']}")
    print(f"вход: {zapis['input']}")
    print(f"выход: {zapis['output']}")
 
 
def vvod_registracii(klient):
    print("--- регистрация ---")
    username = input("логин: ")
    password = input("пароль: ")
    klient.registraciya(username, password)
 
 
def vvod_avtorizacii(klient):
    print("--- авторизация ---")
    username = input("логин: ")
    password = input("пароль: ")
    klient.avtorizaciya(username, password)
 
def vvod_smeny_parola(klient):
    print("\n--- изменение пароля ---")
    old_password = input("старый пароль: ")
    new_password = input("новый пароль: ")
    klient.smena_parola(old_password, new_password)
 
def vvod_shifrovania(klient):
    print("--- шифрование ---")
    tekst = input("введите текст: ")
    telo = klient.shifrovanie(tekst)
    if telo:
        print(f"исходный текст: {tekst}")
        print(f"зашифрованный текст: {telo['zashifrovannyj_tekst']}")
        if "square" in telo:
            pechat_kvadrat(telo["square"])
 
def vvod_rasshifrovki(klient):
    print("--- дешифрование ---")
    print("координаты вводите через пробел, например: 35 36 24 13 16 42")
    posled = input("введите последовательность: ")
    telo = klient.rasshifrovanie(posled)
    if telo:
        print(f"последовательность: {posled}")
        print(f"расшифрованный текст: {telo['rasshifrovannyj_tekst']}")
 
def pokaz_kvadrata(klient):
    telo = klient.kvadrat()
    if telo:
        print(f"--- квадрат полибия {telo['size']} ---")
        pechat_kvadrat(telo["square"])
        print(f"алфавит: {telo['alphabet']}")
 
def pokaz_istorii(klient):
    telo = klient.istoriya()
    if telo:
        print(f"\n--- история операций, всего: {telo['total']} ---")
        if not telo["history"]:
            print("история пуста")
        for zapis in telo["history"]:
            pechat_zapis(zapis)
 
def pokaz_zapisi(klient):
    print("--- одна запись ---")
    nomer = input("id записи: ")
    if not nomer.isdigit():
        print("id должен быть числом")
        return
    telo = klient.zapis(nomer)
    if telo:
        pechat_zapis(telo["zapis"])
 
def vvod_obnovleniya(klient):
    print("--- изменение записи ---")
    nomer = input("id записи: ")
    if not nomer.isdigit():
        print("id должен быть числом")
        return
    input_tekst = input("новый вход (пустая строка - не менять): ")
    output_tekst = input("новый выход (пустая строка - не менять): ")
    telo = klient.obnovit_zapis(nomer,
        input=input_tekst if input_tekst else None,
        output=output_tekst if output_tekst else None)
    if telo:
        print(telo["message"])
        pechat_zapis(telo["zapis"])
 
def vvod_udaleniya(klient):
    print("\n--- удаление записи ---")
    nomer = input("id записи: ")
    if not nomer.isdigit():
        print("id должен быть числом")
        return
    telo = klient.udalit_zapis(nomer)
    if telo:
        print(telo["message"])
 
def nachalnyj_ekran(klient):
    while True:
        print("=== квадрат полибия: вход ===")
        print("1. регистрация")
        print("2. авторизация")
        print("0. выход из приложения")
        vybor = input("выберите действие: ")
        if vybor == "1":
            vvod_registracii(klient)
        elif vybor == "2":
            vvod_avtorizacii(klient)
        elif vybor == "0":
            return False
        else:
            print("неверный ввод")
        if klient.token:
            return True
 
def osnovnoe_menyu(klient):
    while True:
        print(f"\n=== квадрат полибия ({klient.username}) ===")
        print("1. информация о сеюе")
        print("2. изменение пароля")
        print("3. показать квадрат полибия")
        print("4. зашифровать тест")
        print("5. расшифровать последовательность")
        print("6. вся история операций")
        print("7. одна запись истории")
        print("8. изменить запись истории")
        print("9. удалить запись истории")
        print("0. выйти из системы")
        vybor = input("выберите действие: ")
        if vybor == "1":
            klient.ya()
        elif vybor == "2":
            vvod_smeny_parola(klient)
        elif vybor == "3":
            pokaz_kvadrata(klient)
        elif vybor == "4":
            vvod_shifrovania(klient)
        elif vybor == "5":
            vvod_rasshifrovki(klient)
        elif vybor == "6":
            pokaz_istorii(klient)
        elif vybor == "7":
            pokaz_zapisi(klient)
        elif vybor == "8":
            vvod_obnovleniya(klient)
        elif vybor == "9":
            vvod_udaleniya(klient)
        elif vybor == "0":
            klient.vyhod()
            return
        else:
            print("неверный ввод")
 
def main():
    klient = Klient(ADRES)
    while True:
        if not klient.token:
            if not nachalnyj_ekran(klient):
                print("до свидания")
                break
        else:
            osnovnoe_menyu(klient)
if __name__ == "__main__":
    main()