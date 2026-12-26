"""Usa Ultracert-inator come farebbe una persona, contro server veri accesi qui da OpenSSL.

    python prove/prova.py <programma> [--foto cartella]

Su Windows pilota la finestra vera attraverso WebView2; altrove il programma serve la stessa pagina a Chromium.
Se `pebble` (la CA di prova di Let's Encrypt) è nel PATH si prova anche il certificato ACME.
"""
import argparse
import base64
import http.server
import json
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

WINDOWS = sys.platform == 'win32'
expect.set_options(timeout=20000 if WINDOWS else 6000)


def porta_libera():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Banco:
    """Una CA, i suoi certificati e i server che li usano."""

    def __init__(self, qui):
        self.qui, self.processi, self.chieste = qui, [], []
        self.web = porta_libera()
        self.openssl('req -x509 -newkey rsa:2048 -nodes -keyout radice.key -out radice.pem -days 900 -subj /CN=Radice -addext keyUsage=critical,keyCertSign,cRLSign')
        self.cert('intermedia', 'radice', 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash', giorni=800)
        dove = f'http://127.0.0.1:{self.web}'
        online = f'\nauthorityInfoAccess=caIssuers;URI:{dove}/intermedia.cer,OCSP;URI:{dove}/ocsp\ncrlDistributionPoints=URI:{dove}/lista.crl'
        nomi = 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth'
        self.cert('buono', 'intermedia', nomi + online)
        self.cert('soloCrl', 'intermedia', nomi + online.replace(f'OCSP;URI:{dove}/ocsp', f'caIssuers;URI:{dove}/x.cer'))
        self.cert('altro', 'intermedia', 'subjectAltName=DNS:altro.example.it')
        self.cert('orologio', 'radice', 'extendedKeyUsage=critical,timeStamping')
        self.openssl('x509 -in intermedia.pem -outform DER -out intermedia.cer')
        self.openssl('x509 -in radice.pem -outform DER -out radice.cer')
        (qui / 'catena.pem').write_text((qui / 'intermedia.pem').read_text())
        (qui / 'indice').write_text('')
        (qui / 'numero').write_text('01')
        (qui / 'ca.cnf').write_text('[ca]\ndefault_ca=x\n[x]\ndatabase=indice\ncrlnumber=numero\ndefault_md=sha256\ndefault_crl_days=9\n')
        serie = {n: self.openssl(f'x509 -in {n}.pem -noout -serial').strip().split('=')[1] for n in ('buono', 'soloCrl')}
        (qui / 'indice').write_text(f'V\t990101000000Z\t\t{serie["buono"]}\tunknown\t/CN=buono\nR\t990101000000Z\t261201000000Z,keyCompromise\t{serie["soloCrl"]}\tunknown\t/CN=soloCrl\n', newline='\n')
        self.openssl('ca -config ca.cnf -gencrl -cert intermedia.pem -keyfile intermedia.key -out lista.pem')
        self.openssl('crl -in lista.pem -outform DER -out lista.crl')
        (qui / 'serie').write_text('01')
        (qui / 'tsa.cnf').write_text('[tsa]\ndefault_tsa=t\n[t]\nserial=serie\nsigner_cert=orologio.pem\nsigner_key=orologio.key\nsigner_digest=sha256\ndefault_policy=1.2.3.4\ndigests=sha256\ness_cert_id_chain=no\ncerts=radice.pem\n')
        banco = self

        class Servizi(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def rispondi(self, dati, stato=200):
                self.send_response(stato)
                self.send_header('Content-Length', str(len(dati)))
                self.end_headers()
                self.wfile.write(dati)

            def do_GET(self):
                banco.chieste.append(self.path)
                file = qui / self.path.strip('/')
                self.rispondi(file.read_bytes(), 200) if file.suffix in ('.cer', '.crl') and file.exists() else self.rispondi(b'', 404)

            def do_POST(self):
                banco.chieste.append(self.path)
                (qui / 'domanda').write_bytes(self.rfile.read(int(self.headers['Content-Length'])))
                if self.path == '/ocsp':
                    banco.openssl('ocsp -index indice -CA intermedia.pem -rsigner intermedia.pem -rkey intermedia.key -reqin domanda -respout risposta -ndays 5')
                else:
                    banco.openssl('ts -reply -config tsa.cnf -queryfile domanda -out risposta')
                self.rispondi((qui / 'risposta').read_bytes())
        servizi = http.server.ThreadingHTTPServer(('127.0.0.1', self.web), Servizi)
        threading.Thread(target=servizi.serve_forever, daemon=True).start()

    def openssl(self, riga):
        r = subprocess.run(['openssl', *riga.split()], cwd=self.qui, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        assert r.returncode == 0, f'openssl {riga}\n{r.stdout}{r.stderr}'
        return r.stdout

    def cert(self, nome, da, estensioni, giorni=90):
        self.openssl(f'req -newkey rsa:2048 -nodes -keyout {nome}.key -out {nome}.csr -subj /CN={nome}')
        (self.qui / 'est').write_text(estensioni + '\nauthorityKeyIdentifier=keyid\n')
        self.openssl(f'x509 -req -in {nome}.csr -CA {da}.pem -CAkey {da}.key -days {giorni} -extfile est -out {nome}.pem')

    def server(self, opzioni):
        porta = porta_libera()
        self.processi.append(subprocess.Popen(['openssl', 's_server', '-accept', str(porta), '-quiet', '-www', *opzioni.split()], cwd=self.qui, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', porta), 1).close()
                return porta
            except OSError:
                time.sleep(.05)
        raise RuntimeError('openssl s_server non parte')

    def in_chiaro(self, dialogo):
        """Un server che comincia in chiaro: `dialogo` alterna ciò che manda e ciò che deve ricevere, poi parte TLS."""
        contesto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        contesto.load_cert_chain(self.qui / 'buono.pem', self.qui / 'buono.key')

        class Uno(socketserver.BaseRequestHandler):
            def handle(self):
                for i, pezzo in enumerate(dialogo):
                    if i % 2 == 0:
                        self.request.sendall(pezzo)
                    else:
                        letto = b''
                        while pezzo not in letto:
                            nuovo = self.request.recv(4096)
                            if not nuovo:
                                return
                            letto += nuovo
                try:
                    contesto.wrap_socket(self.request, server_side=True).recv(1)
                except OSError:
                    pass
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Uno)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server.server_address[1]


def apri(p, programma, argomenti, ambiente):
    """Accende il programma e restituisce la pagina e il processo."""
    if WINDOWS:
        porta = porta_libera()
        argomento = f'--remote-debugging-port={porta}'
        ambiente = {**ambiente, 'WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS': argomento}
        if 'CI' in os.environ:
            # In CI il programma gira come amministratore, e lì a WebView2 la variabile non basta: serve il registro.
            import winreg
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r'Software\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments') as chiave:
                winreg.SetValueEx(chiave, Path(programma).name, 0, winreg.REG_SZ, argomento)
        processo, visto = subprocess.Popen([programma, *argomenti], env=ambiente), 'niente'
        inizio = time.time()
        for _ in range(300):
            try:
                pagine = p.chromium.connect_over_cdp(f'http://127.0.0.1:{porta}', no_defaults=True).contexts[0].pages
                visto = [pagina.url for pagina in pagine]
                if pagine and 'tauri' in pagine[0].url:
                    print(f'Finestra aperta in {time.time() - inizio:.1f} s')
                    return pagine[0], processo
            except Exception as e:
                visto = str(e)[:300]
            if processo.poll() is not None:
                raise RuntimeError(f'il programma si è chiuso con il codice {processo.returncode}')
            time.sleep(.1)
        accesi = subprocess.run(['powershell', '-NoProfile', '-Command', "Get-CimInstance Win32_Process | Where-Object Name -match 'webview2|ultracert' | ForEach-Object { $_.CommandLine.Substring(0, [Math]::Min(500, $_.CommandLine.Length)) }"], capture_output=True, text=True).stdout
        raise RuntimeError(f'la finestra non si apre: {visto}\nProgrammi accesi:\n{accesi[:2500]}')
    processo = subprocess.Popen([programma, *argomenti], env=ambiente, stdout=subprocess.PIPE, text=True)
    pagina = p.chromium.launch().new_page(viewport={'width': 1320, 'height': 900})
    pagina.goto(processo.stdout.readline().strip())
    return pagina, processo


def prova(pagina, banco, foto):
    qui, errori = banco.qui, []
    pagina.on('pageerror', lambda e: errori.append(str(e)))
    pagina.on('console', lambda m: errori.append(m.text) if 'Content Security Policy' in m.text else None)
    fogli, esito = pagina.locator('.foglio'), pagina.locator('#uEsito')

    def scheda(nome):
        pagina.locator('#tabs').get_by_role('link', name=nome, exact=True).click()

    def scatta(nome):
        if foto:
            pagina.wait_for_timeout(300)
            pagina.screenshot(path=Path(foto) / f'{nome}.png', full_page=True)

    def svuota():
        if pagina.locator('#svuota').is_visible():
            pagina.locator('#svuota').click()
        expect(fogli).to_have_count(0)

    def riga(testo, dove=esito):
        return dove.locator('tbody tr', has_text=testo).first

    def controlla(elenco):
        scheda('Server')
        pagina.locator('#uServer').fill(elenco)
        pagina.locator('#uVai').click()
        expect(pagina.locator('#uVai')).to_be_enabled(timeout=60000)

    # Si parte dalla scheda Server, con il nome, il titolo e lo stile di Tool-inator.
    pagina.reload()
    # Alle conferme si risponde di sì da qui: quelle di WebView2 fanno cadere Playwright.
    pagina.evaluate('window.confirm = () => true')
    expect(pagina).to_have_title('Ultracert-inator')
    expect(pagina.locator('#v-server')).to_be_visible()
    assert pagina.evaluate("document.fonts.ready.then(() => [...document.fonts].some(f => f.status === 'loaded') && [...document.styleSheets].every(s => s.cssRules.length) && document.querySelector('.machine img, header img, main img').naturalWidth > 0)")
    if not WINDOWS:
        # Un altro sito non può dare comandi.
        assert pagina.request.post(pagina.url.split('#')[0] + 'esegui', data='{"comando": "avvio"}', headers={'Origin': 'https://example.it'}).status == 403
    scatta('vuoto')

    # Server: uno a posto, uno vecchio, uno con il nome sbagliato, uno che chiede un certificato, uno spento.
    buono = banco.server('-cert buono.pem -key buono.key -cert_chain catena.pem')
    vecchio = banco.server('-cert buono.pem -key buono.key -cert_chain catena.pem -tls1 -cipher AES128-SHA:DHE-RSA-AES128-SHA:@SECLEVEL=0')
    sbagliato = banco.server('-cert altro.pem -key altro.key')
    chiuso = banco.server('-cert buono.pem -key buono.key -cert_chain catena.pem -Verify 1 -verify_return_error -CAfile radice.pem')
    spento = porta_libera()
    pagina.locator('#uServer').fill('non va bene:')
    pagina.locator('#uVai').click()
    expect(pagina.locator('#uErrore')).to_contain_text('Non capisco')
    inizio = time.time()
    controlla(f'https://localhost:{buono}/pagina\nlocalhost:{vecchio}\nlocalhost:{sbagliato}\nlocalhost:{chiuso}\n127.0.0.1:{spento}\n127.0.0.1/32:{buono},{spento}')
    print(f'5 server in {time.time() - inizio:.1f} s')
    expect(esito.locator('tbody tr')).to_have_count(6)
    expect(riga(f'localhost:{buono}')).to_contain_text('TLS 1.3')
    expect(riga(f'localhost:{buono}')).to_contain_text('Windows non lo accetta' if WINDOWS else 'A posto')
    expect(riga(f'localhost:{vecchio}')).to_contain_text('TLS 1.0, che è superato')
    expect(riga(f'localhost:{sbagliato}')).to_contain_text('non vale per localhost')
    expect(riga(f'localhost:{chiuso}')).to_contain_text('pretende un certificato client')
    expect(riga(f'127.0.0.1:{spento}')).to_contain_text('non risponde nessuno')
    scatta('server')
    riga(f'localhost:{vecchio}').get_by_role('button', name='Esame').click()
    esame = pagina.locator('#uEsame')
    expect(esame).to_contain_text('TLS 1.0: attivo')
    expect(esame).to_contain_text('Cifrature da togliere: RSA_WITH_AES_128_CBC_SHA')
    riga(f'localhost:{buono}').get_by_role('button', name='Esame').click()
    expect(esame).to_contain_text('TLS 1.0: spento')
    expect(esame).to_contain_text('Scambio delle chiavi: ')
    scatta('esame')

    # Con il certificato client giusto lo stesso server accetta.
    pagina.locator('#file').set_input_files([qui / 'buono.pem', qui / 'buono.key', qui / 'intermedia.pem'])
    expect(fogli).to_have_count(3)
    pagina.get_by_text('Opzioni', exact=True).click()
    pagina.locator('#uClient').select_option(label='buono')
    controlla(f'localhost:{chiuso}')
    expect(riga(f'localhost:{chiuso}')).not_to_contain_text('client')
    pagina.locator('#uClient').select_option('')
    svuota()

    # I protocolli che cominciano in chiaro.
    mysql = b'\x0a8.0\0' + b'\1\0\0\0' + b'12345678' + b'\0' + b'\xff\xff' + b'\x21' + b'\0' * 20
    for nome, dialogo in {
        'smtp': [b'220 posta\r\n', b'EHLO', b'250-posta\r\n250-SIZE 1\r\n250 STARTTLS\r\n', b'STARTTLS\r\n', b'220 vai\r\n'],
        'imap': [b'* OK pronto\r\n', b'a STARTTLS\r\n', b'a OK vai\r\n'], 'pop3': [b'+OK pronto\r\n', b'STLS\r\n', b'+OK vai\r\n'],
        'ftp': [b'220-Benvenuto\r\n220 pronto\r\n', b'AUTH TLS\r\n', b'234 vai\r\n'],
        'ldap': [b'', b'1.3.6.1.4.1.1466.20037', b'\x30\x84\0\0\0\x10\x02\1\1\x78\x84\0\0\0\7\x0a\1\0\4\0\4\0'],
        'postgres': [b'', b'\x04\xd2\x16\x2f', b'S'], 'mysql': [len(mysql).to_bytes(3, 'little') + b'\0' + mysql, b'\x21' + b'\0' * 23],
        'rdp': [b'', b'\1\0\x08\0\3\0\0\0', bytes([3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1f, 8, 0, 2, 0, 0, 0])],
        'xmpp': [b'', b"version='1.0'>", b"<stream:stream><stream:features><starttls/></stream:features>", b'xmpp-tls', b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"],
    }.items():
        pagina.locator('#uAvvio').select_option(nome)
        controlla(f'127.0.0.1:{banco.in_chiaro(dialogo)}')
        expect(esito.locator('tbody tr')).to_contain_text('buono')
    controlla(f'127.0.0.1:{banco.in_chiaro([b"", b"version", b"<stream:features/></stream:features>", b"xmpp-tls", b"<failure/>"])}')
    expect(esito.locator('tbody tr')).to_contain_text('non accetta di passare a TLS')
    pagina.locator('#uAvvio').select_option('')

    # Revoca controllata insieme al server: CRL per chi ha solo quella.
    solo_crl = banco.server('-cert soloCrl.pem -key soloCrl.key -cert_chain catena.pem')
    pagina.locator('#uRevoca').check()
    controlla(f'localhost:{buono}\nlocalhost:{solo_crl}')
    expect(riga(f'localhost:{solo_crl}')).to_contain_text('soloCrl è stato revocato')
    expect(riga(f'localhost:{buono}')).not_to_contain_text('revocato')
    assert {'/ocsp', '/lista.crl'} <= set(banco.chieste), banco.chieste

    # Verifica online: dal solo certificato si scaricano emittente e risposta OCSP.
    svuota()
    banco.chieste.clear()
    pagina.locator('#file').set_input_files([qui / 'buono.pem', qui / 'radice.pem'])
    scheda('Verifica')
    expect(pagina.locator('#vEsito')).to_contain_text('Manca')
    pagina.get_by_role('button', name='Completa e controlla online').click()
    expect(pagina.locator('#vEsito h2')).to_have_text('Valido')
    expect(pagina.locator('#vEsito .catena li')).to_have_count(3)
    assert banco.chieste[:2] == ['/intermedia.cer', '/ocsp'], banco.chieste
    if WINDOWS:
        expect(pagina.locator('#vProve')).to_contain_text('Windows non si fida')
    scatta('verifica')
    scheda('Revoca')
    expect(pagina.get_by_role('button', name='Controlla adesso online')).to_be_visible()

    # crt.sh: i nomi trovati si aggiungono all'elenco, senza doppioni e senza quelli con l'asterisco.
    if not WINDOWS:
        voci = json.dumps([{'name_value': 'www.example.it\n*.example.it'}, {'name_value': 'example.it\nWWW.example.it'}, {'name_value': 'example.org'}])
        risposta = {'ok': {'stato': 200, 'intestazioni': {}, 'corpo': base64.b64encode(voci.encode()).decode()}}
        pagina.route('**/esegui', lambda r: r.fulfill(json=risposta) if 'crt.sh' in r.request.post_data else r.continue_())
        scheda('Server')
        pagina.locator('#uServer').fill('example.it')
        pagina.locator('#uDominio').fill('example.it')
        pagina.get_by_role('button', name='Aggiungi i nomi').click()
        expect(pagina.locator('#uServer')).to_have_value('example.it\nwww.example.it')
        pagina.unroute('**/esegui')

    # Le funzioni di Cert-inator restano, accanto a quelle in più.
    svuota()
    pagina.locator('#file').set_input_files([qui / nome for nome in ('buono.pem', 'buono.key', 'intermedia.pem', 'radice.pem')])
    expect(fogli).to_have_count(4)
    pagina.locator('#bCerca').fill('buono')
    expect(fogli).to_have_count(2)
    pagina.locator('#bCerca').fill('')
    pagina.locator('.foglio', has_text='Certificatobuono').click()
    scheda('Verifica')
    expect(pagina.locator('#vAlbero li')).to_have_count(3)
    expect(pagina.locator('#vRapporto option')).to_have_count(5)
    scatta('verifica')
    # Trascinare deve funzionare anche nella finestra di Windows, che tiene per sé il trascinamento dei file.
    pagina.get_by_role('button', name='Riordina o modifica').click()
    catena = pagina.locator('#fFila b')
    expect(catena).to_have_text(['buono', 'intermedia'])
    pagina.locator('#fFila').scroll_into_view_if_needed()
    prima, seconda = (m.bounding_box() for m in pagina.locator('#fFila .maniglia').all())
    pagina.mouse.move(prima['x'] + 16, prima['y'] + 16)
    pagina.mouse.down()
    pagina.mouse.move(prima['x'] + 16, seconda['y'] + 16, steps=8)
    pagina.mouse.up()
    expect(catena).to_have_text(['intermedia', 'buono'])
    scatta('catena')
    pagina.locator('#fOrdina').click()
    expect(catena).to_have_text(['buono', 'intermedia'])
    scheda('Confronta')
    pagina.locator('#xImpronta').fill('2.5.29.17')
    expect(pagina.locator('#xTrovata')).to_have_text('2.5.29.17 è Subject Alternative Name.')

    # Firma con la marca temporale.
    svuota()
    pagina.locator('#file').set_input_files([qui / 'buono.pem', qui / 'buono.key'])
    (qui / 'contratto.txt').write_text('un contratto')
    scheda('Firma')
    pagina.locator('#sFile').set_input_files(qui / 'contratto.txt')
    pagina.locator('#sMarca').check()
    pagina.locator('#sServizio').fill(f'http://127.0.0.1:{banco.web}/marca')
    pagina.locator('#sVai').click()
    pagina.locator('#sEsito').get_by_role('button', name='Metti sul banco').click()
    expect(pagina.locator('#v-leggi')).to_contain_text('Marca temporale di orologio')
    scatta('firma')

    # Cartelle: si trovano certificati e chiavi, anche nei PFX protetti, e niente altro.
    svuota()
    cartella = qui / 'cartella' / 'dentro'
    cartella.mkdir(parents=True)
    for nome in ('buono.pem', 'buono.key'):
        shutil.copy(qui / nome, cartella)
    (cartella / 'finto.crt').write_text('ciao')
    banco.openssl('pkcs12 -export -in altro.pem -inkey altro.key -passout pass:x -out cartella/altro.pfx')
    scheda('Cartelle')
    pagina.locator('#kDove').fill(str(qui / 'non-esiste'))
    pagina.locator('#kVai').click()
    expect(pagina.locator('#kErrore')).to_contain_text('non esiste')
    pagina.locator('#kDove').fill(str(qui / 'cartella'))
    pagina.locator('#kVai').click()
    trovati = pagina.locator('#kEsito')
    expect(trovati).to_contain_text('3 file trovati')
    expect(riga('altro.pfx', trovati)).to_contain_text('Protetto da password')
    scatta('cartelle')
    riga('buono.pem', trovati).get_by_role('button', name='Metti sul banco').click()
    expect(fogli).to_have_count(1)

    if WINDOWS:
        archivio_di_windows(pagina, banco, scheda, svuota, scatta, riga)
    else:
        expect(pagina.locator('#tabs')).not_to_contain_text('Windows')
    acme(pagina, banco, scheda, svuota, scatta)

    # Finestra stretta: niente esce dal riquadro.
    if not WINDOWS:
        pagina.set_viewport_size({'width': 360, 'height': 800})
        for nome in pagina.locator('#tabs a').all_inner_texts():
            scheda(nome)
            pagina.wait_for_timeout(100)
            assert pagina.evaluate('document.documentElement.scrollWidth <= innerWidth'), nome
        scheda('Server')
        scatta('stretto')
    assert not errori, errori


def archivio_di_windows(pagina, banco, scheda, svuota, scatta, riga):
    # Un file scaricato finisce fra i download dell'utente.
    scaricato = Path.home() / 'Downloads' / 'certificati.csv'
    scaricato.unlink(missing_ok=True)
    scheda('Cartelle')
    pagina.get_by_role('button', name='Elenco per Excel').last.click()
    for _ in range(100):
        if scaricato.exists():
            break
        pagina.wait_for_timeout(100)
    assert 'buono.pem' in scaricato.read_text(encoding='utf-8-sig')
    svuota()
    pagina.locator('#file').set_input_files([banco.qui / 'buono.pem', banco.qui / 'buono.key'])
    scheda('Windows')
    dentro = pagina.locator('#wEsito')
    expect(dentro.locator('h2')).to_be_visible()
    for esportabile in (True, False):
        pagina.locator('#wEsportabile').set_checked(esportabile)
        pagina.locator('#wMetti').click()
        expect(riga('buono', dentro)).to_contain_text('con chiave privata')
        riga('buono', dentro).get_by_role('button', name='Esporta').click()
        if esportabile:
            expect(pagina.locator('#v-converti')).to_be_visible()
            scheda('Windows')
        else:
            expect(pagina.locator('#wErrore')).to_contain_text('non si può esportare')
        if esportabile:
            riga('buono', dentro).get_by_role('button', name='Togli').click()
            expect(dentro.locator('tbody tr', has_text='buono')).to_have_count(0)
    scatta('windows')
    # La chiave che resta in Windows firma lo stesso, e la firma è valida.
    svuota()
    riga('buono', dentro).get_by_role('button', name='Metti sul banco').click()
    scheda('Firma')
    pagina.locator('#sMarca').uncheck()
    pagina.locator('#sVai').click()
    pagina.locator('#sEsito').get_by_role('button', name='Metti sul banco').click()
    expect(pagina.locator('#v-leggi')).to_contain_text('1 firma valida')
    scheda('Windows')
    riga('buono', dentro).get_by_role('button', name='Togli').click()
    expect(dentro.locator('tbody tr', has_text='buono')).to_have_count(0)
    pagina.locator('#wNome').select_option('Root')
    expect(dentro).to_contain_text('Microsoft Root')


def acme(pagina, banco, scheda, svuota, scatta):
    if not shutil.which('pebble'):
        print('ACME non provato: manca pebble')
        return
    svuota()
    if WINDOWS:
        if 'CI' not in os.environ:
            print('ACME non provato: per farlo la CA di prova andrebbe messa fra quelle fidate di questo computer')
            return
        subprocess.run(['certutil', '-addstore', 'Root', 'radice.pem'], cwd=banco.qui, check=True, stdout=subprocess.DEVNULL)
    porte = {n: porta_libera() for n in ('acme', 'gestione')}
    (banco.qui / 'completa.pem').write_text((banco.qui / 'buono.pem').read_text() + (banco.qui / 'intermedia.pem').read_text())
    (banco.qui / 'pebble.json').write_text('{"pebble":{"listenAddress":"127.0.0.1:%(acme)d","managementListenAddress":"127.0.0.1:%(gestione)d","certificate":"completa.pem","privateKey":"buono.key","httpPort":5002,"tlsPort":5001}}' % porte)
    banco.processi.append(subprocess.Popen(['pebble', '-config', 'pebble.json'], cwd=banco.qui, env={**os.environ, 'PEBBLE_VA_ALWAYS_VALID': '1', 'PEBBLE_VA_NOSLEEP': '1'}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    scheda('Let’s Encrypt')
    pagina.locator('#aNomi').fill('www.example.it\n*.example.it')
    pagina.locator('#aVai').click()
    expect(pagina.locator('#aErrore')).to_contain_text('accettare le condizioni')
    pagina.locator('#aOk').check()
    pagina.locator('#aCa').select_option('altro')
    pagina.locator('#aAltra').fill(f'https://localhost:{porte["acme"]}/dir')
    time.sleep(1)
    pagina.locator('#aVai').click()
    sfide = pagina.locator('#aEsito')
    expect(sfide).to_contain_text('_acme-challenge.www.example.it')
    expect(sfide.locator('.sfida')).to_have_count(2)
    scatta('acme')
    pagina.get_by_role('button', name='Fatto, chiedi il certificato').click()
    expect(pagina.locator('.foglio', has_text='Certificatowww.example.it')).to_contain_text('con chiave', timeout=60000)
    scheda('Leggi')
    expect(pagina.locator('#v-leggi')).to_contain_text('DNS:*.example.it')
    if WINDOWS:
        # Ora che la radice è fidata, Windows accetta il server.
        svuota()
        pagina.locator('#file').set_input_files([banco.qui / 'buono.pem', banco.qui / 'intermedia.pem', banco.qui / 'radice.pem'])
        scheda('Verifica')
        expect(pagina.locator('#vProve')).to_contain_text('Windows si fida')
        subprocess.run(['certutil', '-delstore', 'Root', 'Radice'], check=True, stdout=subprocess.DEVNULL)


def main():
    opzioni = argparse.ArgumentParser()
    opzioni.add_argument('programma')
    opzioni.add_argument('--foto')
    opzioni = opzioni.parse_args()
    if opzioni.foto:
        Path(opzioni.foto).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as cartella, sync_playwright() as p:
        banco, programma = Banco(Path(cartella)), None
        # Per pebble: la CA di prova è fidata solo qui.
        ambiente = {**os.environ, 'SSL_CERT_FILE': str(banco.qui / 'radice.pem')}
        try:
            programma = str(Path(opzioni.programma).resolve())
            pagina, acceso = apri(p, programma, [], ambiente)
            banco.processi.append(acceso)
            try:
                prova(pagina, banco, opzioni.foto)
            except BaseException as e:
                print('Non va:', str(e)[:1500], traceback.format_tb(e.__traceback__)[1:3], flush=True)
                print('Errori nella pagina:', [t for t in pagina.locator('.error, #toast').all_inner_texts() if t])
                if opzioni.foto:
                    pagina.screenshot(path=Path(opzioni.foto) / 'errore.png', full_page=True)
                raise
            acceso.kill()
            # Un file passato al programma, come con «Apri con», si apre subito.
            pagina, acceso = apri(p, programma, [str(banco.qui / 'altro.pem')], ambiente)
            banco.processi.append(acceso)
            expect(pagina.locator('#v-leggi')).to_contain_text('altro.example.it')
            print('Tutto a posto')
        finally:
            for processo in banco.processi:
                processo.kill()


if __name__ == '__main__':
    main()
