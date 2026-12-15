# AI Observatory M04 · Debian 13 a Windows x64

Na server přenes soubor `ai-observatory-server_2.0.0~m04-1_amd64.deb`. Obsahuje sestavenou linuxovou aplikaci. Rust ani Cargo na serverové VM nepotřebuješ. Na Windows patří `ao-client.exe` z publikovaného ZIPu a veřejný soubor `trust.json` z nového serveru.

Balíčky jsou laboratorní a bez produkčního podpisu. Použij izolované VM. Před instalací je vhodný snímek čisté VM. Výchozí porty jsou stejné jako u staré verze 0.2.4. Průvodce nic nemaže ani nenastavuje ve firewallu.

## 1. Na Debianu ověř adresu a porty

Spusť v konzoli Debianu. Příkazy jen čtou místní stav.

```bash
cat /etc/debian_version
dpkg --print-architecture
ip -br -4 addr
sudo ss -H -ltnp '( sport = :443 or sport = :9443 or sport = :9444 )'
sudo ls -ld /var/lib/ao-m04 /var/lib/ao-m04-db 2>/dev/null || true
```

Očekáváš Debian 13, architekturu `amd64`, vlastní adresu serveru a volné porty. Adresa `192.0.2.10` a účet `operator` jsou příklady. Nahraď je ve všech příkazech vlastní adresou serveru a účtem s přístupem přes SSH. Soubory lze přenést i pomocí offline média. Zajisti, že zůstane stabilní.

Pokud na zvolené adrese naslouchá stará brána, nic nevypínej naslepo. Použij čistou VM nebo před prvním nastavením zvol jinou volnou trojici portů. Při existující instalaci M04 zachovej data i klíče a vynech první nastavení. Na stroji s předchozí verzí 0.2.4 starý adresář ani databázi do M04 nekopíruj.

## 2. Přenes balíček

Na Windows ve složce se staženým souborem spusť PowerShell.

```powershell
$deb = 'ai-observatory-server_2.0.0~m04-1_amd64.deb'
Get-FileHash -LiteralPath ".\$deb" -Algorithm SHA256
scp ".\$deb" operator@192.0.2.10:
```

Očekávaný SHA-256 balíčku je `c5d20eeb5916924f5e9d99ca52d11a7fdc8e7e901b578b449334945916baf056`. Při neshodě nepokračuj. Pokud používáš kompletní archiv, po rozbalení je soubor v adresáři `ao-m04-debian13` spolu s kontrolním seznamem `SHA256SUMS`.

## 3. Instalace na Debianu

V domovském adresáři uživatele `operator` ověř součet a nech APT vypsat plán instalace. APT může potřebovat přístup ke schváleným repozitářům Debianu.

```bash
cd "$HOME"
deb='ai-observatory-server_2.0.0~m04-1_amd64.deb'
echo "c5d20eeb5916924f5e9d99ca52d11a7fdc8e7e901b578b449334945916baf056  $deb" | sha256sum -c - &&
sudo apt update &&
sudo apt install --no-install-recommends "./$deb"
```

Pokud APT navrhne odstranění jiných služeb, instalaci nepotvrzuj. Distribuční balíčky PostgreSQL mohou vytvořit vlastní výchozí cluster. Zkontroluj ho pomocí `pg_lsclusters`. M04 má oddělená data v `/var/lib/ao-m04-db/data` a vlastní unixový socket `/run/ao-pg/.s.PGSQL.55404`. M04 pro databázi neotevírá TCP port a do existujícího clusteru nic nezapisuje.

### První nastavení

Před spuštěním vyber správnou IP a volné porty. Příkaz inicializuje data, vytváří vlastní certifikáty a žádá heslo administrátora o délce 12 až 128 znaků.

```bash
sudo ao-setup 192.0.2.10
```

Pokud potřebuješ jinou trojici portů, použij při **prvním** nastavení místo předchozího příkazu například `sudo ao-setup 192.0.2.10 --web 8443 --ingest 19443 --enroll 19444`. Volnost těchto portů předem ověř přes `ss`. Prohlížeč pak otevře `https://192.0.2.10:8443/`. Klient si cílové porty přečte z ověřeného souboru důvěry.

Po úspěšném nastavení ověř obě služby.

```bash
sudo systemctl is-active ao-postgres.service ao-server.service
sudo systemctl status ao-postgres.service ao-server.service --no-pager
sudo ss -H -ltnp '( sport = :443 or sport = :9443 or sport = :9444 )'
sudo ss -lx | grep -F '.s.PGSQL.55404'
```

Očekáváš dvakrát `active`, tři aplikační porty na vybrané adrese a databázový socket. Při chybě zastav postup. Nemaž data ani neopakuj inicializaci po částečném selhání. Pro místní diagnostiku použij `sudo journalctl -u ao-postgres.service -u ao-server.service -n 50 --no-pager`. Před sdílením odstraň případné citlivé údaje.

## 4. Připoj Windows

Na Debianu si opiš otisky z důvěryhodné konzole. Vyexportuj jen dva veřejné soubory do nového adresáře.

```bash
sudo sha256sum /var/lib/ao-m04/{trust.json,admin-ca.crt}
mkdir -m 700 "$HOME/m04-public" &&
sudo install -m 0644 /var/lib/ao-m04/{trust.json,admin-ca.crt} "$HOME/m04-public/"
```

Na Windows ověř přes `Get-FileHash .\ao-client-windows-x64.zip -Algorithm SHA256` otisk ZIPu `35f9ee7a4508fec949e31a21085e9778a903d9da9c8f019fb2c7357039ea1cd0`. Při shodě rozbal `ao-client-windows-x64.zip` a otevři PowerShell přímo vedle `ao-client.exe`.

```powershell
scp operator@192.0.2.10:m04-public/trust.json .
scp operator@192.0.2.10:m04-public/admin-ca.crt .
Get-FileHash -Algorithm SHA256 -LiteralPath .\trust.json, .\admin-ca.crt, .\ao-client.exe
```

Porovnej první dva otisky s konzolí Debianu a třetí s `22e4cab8ecc6d2e98e8aa5e4c7a3e046cbfd4d351e02db3c01e56fbc2e7b4cf5`. Soubor EXE se shoduje se souborem v předaném ZIPu. V případě neshody zastav postup.

1. V odděleném laboratorním profilu prohlížeče správce nastav důvěru k ověřenému `admin-ca.crt`. Použij přesnou adresu z výstupu `ao-setup`. Nepřeskakuj varování TLS.
2. V administraci otevři **Zařízení → Vytvořit jednorázový kód**. Platí 10 minut. Kód nikomu dalšímu nesděluj.
3. Jako běžný uživatel spusť `.\ao-client.exe`. Zadej otisk `trust.json` přímo z konzole Debianu a jednorázový kód. Při systémové blokaci nepřepisuj bezpečnostní politiku.
4. V administraci obnov seznam. Do 15 minut porovnej celý otisk stanice v obou oknech, při shodě přiřaď např. `LAB-PC-017` a potvrď rozsah Windows. V klientovi stiskni Enter.
5. Volba **4** ověří spojení a oprávnění bez vytvoření pozorování. Volba **1** připraví místní náhled. Volba **3** ho zahodí. Pouze **2** potvrdí neprázdný náhled k odeslání. **Q** klienta ukončí.

## 5. Krátká zkouška výpadku

Po první potvrzené dávce na Debianu zastav pouze aplikaci příkazem `sudo systemctl stop ao-server.service`. V klientovi zvol 1 a při pozitivním nálezu 2. Počkej na hlášení o uložení do fronty. Obnov službu pomocí `sudo systemctl start ao-server.service` a nech klienta běžet do potvrzení. Opakování začíná po 3 až 6 sekundách. Při delším výpadku může interval dosáhnout 10 minut.

Bez pozitivního nálezu se dávka nevytvoří. Jedna stanice ponechá grafy prázdné i po úspěšném doručení. Přehledy mají hranici pěti různých klíčů pro každou denní skupinu a uzávěrku D+9. Instalace nebo běh aplikace samy o sobě nedokládají použití AI.

## Ověření zveřejněných souborů

Klient pro GitHub byl sestaven z týchž zdrojů bez místních cest a symbolů. Prošlo všech 13 syntetických testů klienta. Při úpravě dokumentace se změnil otisk zdrojového archivu. Instalační DEB zůstává beze změny. Starší text uvnitř DEB o chybějícím balíčku `libc` už pro přiložený zdrojový archiv neplatí.

## Výsledky podle původního předávacího protokolu pro Debian

Na Debianu 13 amd64 proběhlo sestavení dodaných zdrojů beze změny aplikace pomocí Rustu a Cargo 1.94.0. Doplněný archiv `libc-0.2.191.crate` odpovídá SHA-256 v Cargo.lock. Všech devět serverových testů prošlo. Zkontrolován byl obsah .deb, shoda jeho binárního souboru se sestaveným programem a definice obou služeb přes systemd-analyze verify v připraveném adresáři.

Kontrola SQL v samostatném režimu PostgreSQL 17.12 prokázala zachování dvou hodnot po jedničce po opakování a skrytí údajů jediné stanice při simulované uzávěrce D+9. Původní zkouška přes unixový socket se zde nemohla spustit kvůli omezení prostředí.

Pro funkční zkoušku vznikla zvláštní kopie serveru se změnou jediného parametru databázového spojení na 127.0.0.1. Na místním TLS 1.3 prošlo přihlášení, registrace syntetického klienta, schválení, podepsané potvrzení, zachování dávky při výpadku, obnovení fronty a opakované doručení. Dvě dávky po dvou pozorováních daly celkem čtyři i po dalším opakování. Testovací instance byly ukončené a dočasná data odstraněna.

Balíček obsahuje původní sestavení s unixovým socketem. Skutečná instalace přes APT a systemd, oprávnění socketu, běh Windows EXE, rozpoznání reálných aplikací a přenos mezi VM zůstávají k ověření.
