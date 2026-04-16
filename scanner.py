import requests
from colorama import Fore, init

init(autoreset=True)

# ─── Configuração ────────────────────────────────────────────
TARGET = "http://localhost"  # alvo de teste (site legal para isso)
HEADERS = {"User-Agent": "Mozilla/5.0 (WebScanner/1.0)"}

# ─── Payloads ────────────────────────────────────────────────
SQL_PAYLOADS = ["'", '"', "' OR '1'='1", "' OR 1=1--", '" OR 1=1--']
XSS_PAYLOADS = ["<script>alert(1)</script>", '"><img src=x onerror=alert(1)>']
DIRS = ["admin", "login", "backup", "config", "uploads", ".git", "phpinfo.php"]

# ─── Helpers (funções de output colorido) ────────────────────
def ok(msg):   print(Fore.GREEN  + f"[+] {msg}")
def warn(msg): print(Fore.YELLOW + f"[!] {msg}")
def info(msg): print(Fore.CYAN   + f"[*] {msg}")
def fail(msg): print(Fore.RED    + f"[-] {msg}")

# ─── Função base de requisição ───────────────────────────────
def get(url, params=None):
    try:
        r = requests.get(url, params=params, headers=HEADERS, timeout=5)
        return r
    except requests.RequestException:
        return None

# ─── 1. SQL Injection ─────────────────────────────────────────
def test_sqli(url):
    info("Testando SQL Injection...")
    # Palavras que aparecem no HTML quando o banco de dados vaza um erro
    errors = ["sql", "mysql", "syntax", "odbc", "warning", "error", "query"]
    found = False

    for payload in SQL_PAYLOADS:
        r = get(url, params={"id": payload, "search": payload})
        if r and any(e in r.text.lower() for e in errors):
            ok(f"SQLi detectado com payload: {payload}")
            found = True

    if not found:
        fail("Nenhuma indicação de SQLi encontrada.")

# ─── 2. XSS Refletido ────────────────────────────────────────
def test_xss(url):
    info("Testando XSS Refletido...")
    found = False

    for payload in XSS_PAYLOADS:
        r = get(url, params={"q": payload, "search": payload})
        # Se o payload aparece intacto no HTML, o site não está sanitizando
        if r and payload in r.text:
            ok(f"XSS refletido detectado com payload: {payload}")
            found = True

    if not found:
        fail("Nenhum XSS refletido encontrado.")

# ─── 3. Diretórios Expostos ───────────────────────────────────
def test_dirs(base_url):
    info("Buscando diretórios e arquivos expostos...")
    found = False

    for d in DIRS:
        url = f"{base_url.rstrip('/')}/{d}"
        r = get(url)
        if r:
            if r.status_code == 200:
                ok(f"Encontrado [200]: {url}")
                found = True
            elif r.status_code == 403:
                warn(f"Bloqueado mas existe [403]: {url}")
                found = True

    if not found:
        fail("Nenhum diretório sensível encontrado.")

# ─── Main ─────────────────────────────────────────────────────
if __name__ == "__main__":
    print(Fore.MAGENTA + f"\n=== Web Scanner | Alvo: {TARGET} ===\n")
    test_sqli(TARGET)
    print()
    test_xss(TARGET)
    print()
    test_dirs(TARGET)
    print(Fore.MAGENTA + "\n=== Scan finalizado ===\n")