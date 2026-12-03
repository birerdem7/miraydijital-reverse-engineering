import json
import os

import io
import requests  # pyright: ignore[reportMissingModuleSource]
import hashlib
import hmac
from Crypto.Cipher import AES  # pyright: ignore[reportMissingImports]
from PIL import Image  # pyright: ignore[reportMissingImports]
import img2pdf  # pyright: ignore[reportMissingImports]

api_key = os.getenv("API_KEY")

cookies = {
    '__RequestVerificationToken': 'XEvOPs3Q2zGUMn7EIzJ29HYWyzs3xC8fcfm3u0mKFTjV8mDsl6K5AMzt_85mb_7O54zoPTR8EVaBgc2GLTGIG3kI-ruahPIVmwilhoHYfdI1',
    'DEVAPP.AUTH': 'AF6F96067976436ED12F1F9FAF81A113CD2D69EB30C5903D5F1C7562BFF6278F872846E6393F909A3CDB1D4435FF330C7B8E78F37AF0C6E52F0C84C32D5D843A70B2A995CF92DC4E2F6961E101A82623B14F86E6D765495B703C26B7C526623C822AFBBB02453C000F37CF20178A57790F6AEFCDD007EE975F14B2F83C04CEE1',
    'DEVAPP.SID': '8fda7fbed04740ef89f0b9aefda53e89',
    'DevApp.User': '75b843be-90cf-41b1-85cf-6124d30cf321',
    'DevApp.ManagedSchool-75b843be-90cf-41b1-85cf-6124d30cf321': '9804',
}

headers = {
    'sec-ch-ua-platform': '"Linux"',
    'x-client-app': 'library',
    'authorization': f'Bearer {api_key}',
    'sec-ch-ua': '"Not.A/Brand";v="24", "Chromium";v="158"',
    'sec-ch-ua-mobile': '?0',
    'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
    'accept': 'application/json',
    'x-client-version': '3.0.8',
    'x-client-device': 'Web - chrome - Linux x86_64',
    'sec-fetch-site': 'same-origin',
    'sec-fetch-mode': 'cors',
    'sec-fetch-dest': 'empty',
    'referer': 'https://miraydijital.com/library/miray/books',
    'accept-language': 'en-US,en;q=0.9',
    # 'cookie': '__RequestVerificationToken=XEvOPs3Q2zGUMn7EIzJ29HYWyzs3xC8fcfm3u0mKFTjV8mDsl6K5AMzt_85mb_7O54zoPTR8EVaBgc2GLTGIG3kI-ruahPIVmwilhoHYfdI1; DEVAPP.AUTH=AF6F96067976436ED12F1F9FAF81A113CD2D69EB30C5903D5F1C7562BFF6278F872846E6393F909A3CDB1D4435FF330C7B8E78F37AF0C6E52F0C84C32D5D843A70B2A995CF92DC4E2F6961E101A82623B14F86E6D765495B703C26B7C526623C822AFBBB02453C000F37CF20178A57790F6AEFCDD007EE975F14B2F83C04CEE1; DEVAPP.SID=8fda7fbed04740ef89f0b9aefda53e89; DevApp.User=75b843be-90cf-41b1-85cf-6124d30cf321; DevApp.ManagedSchool-75b843be-90cf-41b1-85cf-6124d30cf321=9804',
    'priority': 'u=1, i',
}


def decrypt_sbp(payload: bytes, ticket: str, book_id: int) -> bytes:
    """Decrypt an SBP container: AES-256-CBC + HMAC-SHA256 integrity check."""
    if len(payload) < 52 or payload[:4] != b"SBP\x01":
        raise ValueError("Not an SBP payload (bad magic).")

    key_input = f"sb-page-v1|{ticket}|{book_id}".encode()
    key = hashlib.sha256(key_input).digest()

    iv, ciphertext, mac = payload[4:20], payload[20:-32], payload[-32:]

    expected = hmac.new(key + b"\x00" * 32, payload[4:-32],
                        hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError("HMAC mismatch — wrong ticket or corrupted payload.")

    plain = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
    pad = plain[-1]
    if 1 <= pad <= 16:
        plain = plain[:-pad]
    return plain


response = requests.get('https://miraydijital.com/api/smartbook/SbPublic/GetBooks', cookies=cookies, headers=headers)
books = json.loads(response.text)["books"]

for book in books:
    print(book["id"],book["title"])

wantedBooks = input("pdf olarak çıkarmak istediğiniz kitap IDlerini virgülle ayırarak yazınız. örn.(1332,1234,9999): ")
wantedBooks = [book.strip() for book in wantedBooks.split(",")]

for bookId in wantedBooks:

    params = {
        'bookId': str(bookId),
        'includePageItems': 'true',
        'includePageImages': 'false',
        'includeGfImages': 'false',
        'qpk': 'true',
    }
    response = requests.get(
        'https://miraydijital.com/api/smartbook/SbPublic/GetSmartBook',
        params=params,
        cookies=cookies,
        headers=headers,
    )

    resp = json.loads(response.text)

    json_str= json.dumps(resp, indent=2)
    with open(f"{bookId}.json", "w") as f:
        f.write(json_str)

    images =[]
    for page in resp["pages"]:
        pageimage = requests.get(f"https://miraydijital.com/api/{page['pageImageUrl']}",
            cookies=cookies,headers=headers)
        ticket = page["pageImageUrl"].split("&")[2].split("=")[1]

        image = decrypt_sbp(pageimage.content, ticket, book_id=int(bookId))
        images.append(image)

    with open(f"{bookId}.pdf","wb") as f:
        f.write(img2pdf.convert(images))
    print(f"{bookId}.pdf yazıldı.")
    print(f"{bookId}.json yazıldı.")
