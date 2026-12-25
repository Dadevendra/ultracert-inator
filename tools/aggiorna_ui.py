"""Copia in ui/ la pagina e gli asset di Cert-inator, con le poche righe che cambiano.

    python tools/aggiorna_ui.py ../tool-inator

La pagina resta quella di tool-inator: le aggiunte stanno in ui/ultra.js e ui/ultra.css, scritti a mano.
Se nella pagina una di queste righe non c'è più, lo script si ferma: va aggiornata qui.
"""
import re
import shutil
import sys
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / 'ui'
CAMBI = [
    ('<title>Cert-inator</title>', '<title>Ultracert-inator</title>'),
    ('<h1>Cert-inator</h1>', '<h1>Ultracert-inator</h1>'),
    ('</head>', '<link rel="stylesheet" href="./ultra.css">\n<script src="./ultra.js"></script>\n</head>'),
    ('<a class="lab-home" data-lab-home href="./index.html#tools">← Tool-inator</a>',
     '<a class="lab-home" href="https://dadevendra.github.io/tool-inator/" target="_blank" rel="noopener noreferrer">Tool-inator ↗</a>'),
    (r're:<p class="lead">.*?</p>\s*<p class="potenzia".*?</p>',
     '<p class="lead">Tutto ciò che fa Cert-inator, più i server, le cartelle, l’archivio di Windows, le revoche e Let’s Encrypt. Chiavi e password non lasciano questo computer.</p>'),
    (r're:Certificati, chiavi e password restano in questa pagina:.*?incollare qui tutto ciò che stampa\.',
     'Certificati, chiavi e password restano in questo computer e chiudendo il programma spariscono; si salva solo l’elenco dei server. '
     'In rete va ciò che chiedi: il collegamento ai server, le richieste di CRL, OCSP, emittenti e marche temporali, i nomi cercati su crt.sh, le domande alla CA per un certificato nuovo.'),
    (r're:\n?<template id="scheda">.*?</template>', ''),
]


def main():
    origine = Path(sys.argv[1])
    pagina = (origine / 'Cert-inator.html').read_text(encoding='utf-8')
    for vecchio, nuovo in CAMBI:
        schema = vecchio[3:] if vecchio.startswith('re:') else re.escape(vecchio)
        pagina, volte = re.subn(schema, lambda _: nuovo, pagina, flags=re.S)
        if volte != 1:
            sys.exit(f'Trovato {volte} volte, invece di una: {vecchio}')
    shutil.rmtree(UI / 'assets', ignore_errors=True)
    voluti = set(re.findall(r'(?:src|href)="\./(assets/[^"]+)"', pagina))
    for foglio in [v for v in voluti if v.endswith('.css')]:
        testo = (origine / foglio).read_text(encoding='utf-8')
        voluti |= {str((Path(foglio).parent / v).as_posix()) for v in re.findall(r'url\("?\'?((?!data:|#)[^"\')]+)', testo)}
    for voce in sorted(voluti):
        voce = Path(*[p for p in Path(voce).parts if p != '.'])
        (UI / voce).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origine / voce, UI / voce)
        print(voce)
    (UI / 'index.html').write_text(pagina, encoding='utf-8')


if __name__ == '__main__':
    main()
