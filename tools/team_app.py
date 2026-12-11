#!/usr/bin/env python3
"""Team-App „E-Mädels Alpenrod“ (team/index.html) entschlüsseln und wieder verschlüsseln.

  TEAM_PW='…' python3 tools/team_app.py entpacken   -> team-app.html (Klartext, NICHT committen!)
  TEAM_PW='…' python3 tools/team_app.py packen      -> schreibt team/index.html neu (gleiches Salt/Passwort)

Salt und Iterationen bleiben gleich, damit Geräte, die das Passwort schon gespeichert haben,
ohne neue Eingabe weiterlaufen. Benötigt: pip install cryptography
"""
import os, re, sys, base64, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIEL = os.path.join(R, 'team', 'index.html'); KLAR = os.path.join(R, 'team-app.html')

def schluessel(html):
    pw = os.environ.get('TEAM_PW') or sys.exit('Bitte TEAM_PW setzen.')
    salt = re.search(r'var SALT="([^"]+)"', html).group(1); it = int(re.search(r'ITER=(\d+)', html).group(1))
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), base64.b64decode(salt), it, 32)

html = open(ZIEL, encoding='utf-8').read()
m = re.search(r'(<script id="enc" type="text/plain">)([^<]*)(</script>)', html)
key = schluessel(html)
if sys.argv[1:] == ['entpacken']:
    raw = base64.b64decode(m.group(2)); klar = AESGCM(key).decrypt(raw[:12], raw[12:], None)
    open(KLAR, 'wb').write(klar); print('entpackt ->', KLAR)
elif sys.argv[1:] == ['packen']:
    iv = os.urandom(12); pl = base64.b64encode(iv + AESGCM(key).encrypt(iv, open(KLAR, 'rb').read(), None)).decode()
    open(ZIEL, 'w', encoding='utf-8').write(html[:m.start(2)] + pl + html[m.end(2):]); print('gepackt ->', ZIEL)
else:
    sys.exit(__doc__)
