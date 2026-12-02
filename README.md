# L34RN3XPL0IT

Interaktywny trening exploit developmentu pod OSED (EXP-301): 13 modułów i 94 leveli (ASM, RE, RE protokołu sieciowego, BOF, SEH, Egghunter, ROP, szukanie gadżetów, DEP+ROP z VirtualProtect/VirtualAlloc/WriteProcessMemory, Format string, Shellcode, shellcode w emulatorze, WinDbg). Strona wymaga konta. Postęp każdego użytkownika trzymany jest na serwerze.

Dodatkowo:

- **tryb losowy**: po zaliczeniu levelu przycisk „nowy wariant” losuje offsety, adresy, bad chars, porty, stringi itd. (RE, NET, BOF, SEH, EGG, GAD, FMT, SC, SCE). Każdy wariant ma wygenerowane rozwiązanie, więc zawsze da się go przejść. Gym ROP/DEP losuje ASLR i stos sam z siebie.
- **odznaki i ranking**: punkty = levele×10 + losowe warianty×5 + levele bez podpowiedzi×3 + odznaki×25. W rankingu widać tylko osoby, które to zostawiły włączone (przełącznik na stronie rankingu).
- **panel admina** (`#admin`): konta (reset hasła z tymczasowym hasłem, wylogowanie, blokada, usuwanie, nadawanie admina), tryb rejestracji i kod zaproszenia, statystyki, na którym levelu ludzie utykają.

Node.js >= 18, **zero zależności** (`npm install` niczego nie pobiera i nie jest potrzebny).

## Uruchomienie na serwerze (pm2)

```bash
# skopiuj katalog na serwer, np. do /opt/l34rn3xpl0it
cd /opt/l34rn3xpl0it
cp .env.example .env        # ustaw PORT, COOKIE_SECURE, INVITE_CODE...
pm2 start ecosystem.config.js
pm2 save                    # żeby wstało po restarcie (raz: pm2 startup)
```

Logi: `pm2 logs l34rn3xpl0it`. Restart po aktualizacji plików: `pm2 restart l34rn3xpl0it`.

> Jedna instancja (`fork`). Dane są w plikach JSON, więc nie uruchamiaj trybu `cluster`.

## Konfiguracja (.env)

| zmienna | domyślnie | opis |
|---|---|---|
| `PORT` | 3000 | port aplikacji |
| `HOST` | 127.0.0.1 | `127.0.0.1` za reverse proxy, `0.0.0.0` gdy bez proxy |
| `COOKIE_SECURE` | 0 | `1` gdy strona jest po HTTPS (ciasteczko `Secure` + HSTS) |
| `TRUST_PROXY` | 0 | `1` za nginx/caddy (prawdziwe IP do limitów prób) |
| `REGISTRATION` | open | `closed` wyłącza rejestrację (wartość startowa — panel admina zapisuje zmiany do `data/settings.json`, które mają pierwszeństwo) |
| `INVITE_CODE` | (pusto) | jeśli ustawiony, rejestracja wymaga kodu |
| `ADMIN_USERS` | (pusto) | loginy adminów po przecinku |
| `SESSION_DAYS` | 30 | ważność sesji |
| `DATA_DIR` | ./data | gdzie leżą konta i postęp |

## nginx (HTTPS)

```nginx
server {
    server_name learn.example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    # listen 443 ssl; certyfikat np. z certbota: certbot --nginx -d learn.example.com
}
```

Dla nginx ustaw w `.env`: `HOST=127.0.0.1`, `TRUST_PROXY=1`, `COOKIE_SECURE=1`.

## Zarządzanie kontami

**Admin:** pierwsze konto zarejestrowane na świeżej instalacji dostaje uprawnienia admina (chyba że ustawisz `ADMIN_USERS`). Kolejnych adminów nadajesz w panelu albo z CLI. Najwygodniej robić to w panelu (`#admin`) — CLI wymaga restartu serwera.

```bash
node tools/adduser.js list
node tools/adduser.js add jan          # dodaje konto (hasło interaktywnie)
node tools/adduser.js passwd jan       # reset hasła
node tools/adduser.js del jan          # usuwa konto i postęp
node tools/adduser.js admin jan        # nadaje admina (unadmin zabiera)
pm2 restart l34rn3xpl0it               # serwer trzyma konta w pamięci
```

Prywatny portal tylko dla zaproszonych: `REGISTRATION=closed` i zakładanie kont przez `adduser.js`, albo `INVITE_CODE=...`.

## Bezpieczeństwo w skrócie

- hasła: scrypt (N=16384, sól 16 B), porównanie w stałym czasie
- sesja: losowy token 256-bit w ciasteczku `HttpOnly; SameSite=Lax` (+`Secure`), na dysku tylko jego SHA-256
- CSRF: zapisujące API przyjmuje tylko `application/json` z tym samym `Origin`
- limity: 20 nieudanych logowań na IP i 10 na login w ciągu 15 min, 5 rejestracji na IP na godzinę
- CSP bez inline skryptów, `X-Frame-Options: DENY`, `nosniff`
- bez logowania nie da się pobrać nawet JS-ów portalu, publiczne są tylko strona logowania i CSS

## Backup

Wystarczy skopiować katalog `data/` (`users.json`, `sessions.json`, `settings.json`, `progress/*.json`).

## Struktura

```
server.js               serwer HTTP: auth, sesje, API postępu, statyki
ecosystem.config.js     konfiguracja pm2
tools/adduser.js        admin CLI do kont
public/login.html       logowanie / rejestracja (ASCII logo)
public/index.html       portal
public/js/              core, asm (emulator x86), asmenc (asembler → bajty), payload (symulator stosu/SEH/egg),
                        content (levele + generatory wariantów), net (pakiety), gadhunt (rp++),
                        sce (shellcode), rop (ROP/DEP gym), badges (odznaki, wspólne z serwerem),
                        social (ranking, admin), app (sesja + sync), auth, logo
```
