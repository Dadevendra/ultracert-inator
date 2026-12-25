/* Ultracert-inator: ciò che si aggiunge a Cert-inator. La pagina chiama questa funzione appena è pronta. */
'use strict';
window.ultracert = async c => {
const {$, h, tasto, prove, stato, scarica, nomeFile, quanti, opzioni, righeDi, VISTE, agganci, metti, principale, mostra, vai, del, certificati, chiaveDi} = c;
const {io, keys, x509, pkcs, chain, report, cms, hex, b64, unb64, der, equal} = CERT, {fmt} = chain, ALTRO = 'altro';

/* ---------- il programma che sta sotto ---------- */
async function nativo(comando, dati = {}) {
  if (window.__TAURI__) return window.__TAURI__.core.invoke('esegui', {comando, dati}).catch(e => { throw new Error(e); });
  const r = await (await fetch('/esegui', {method: 'POST', body: JSON.stringify({comando, dati})})).json();
  if ('errore' in r) throw new Error(r.errore);
  return r.ok;
}
async function http(url, {corpo, ...altro} = {}) {
  const r = await nativo('http', {url, corpo: corpo ? b64(corpo) : '', ...altro}), dati = unb64(r.corpo);
  return {...r, dati, json: () => JSON.parse(new TextDecoder().decode(dati))};
}
const scaricato = async (url, altro) => { const r = await http(url, altro); if (r.stato >= 400) throw new Error(`${new URL(url).host} risponde ${r.stato}`); return r.dati; };
/* al massimo `insieme` lavori alla volta */
async function molti(lista, insieme, lavoro) {
  let i = 0;
  await Promise.all(Array.from({length: Math.min(insieme, lista.length)}, async () => { while (i < lista.length) await lavoro(lista[i++]); }));
}
const aggancia = (voce, titolo, html) => {
  const s = h('section', {id: 'v-' + voce, hidden: true}); s.innerHTML = html;
  $('v-leggi').before(s); $('tabs').insertBefore(h('a', {href: '#' + voce}, titolo), $('tabs').querySelector('[href="#leggi"]'));
};
const riga = (esito, titolo, testo) => h('div', {class: 'esito-riga'}, stato(esito, true), h('span', null, titolo), testo && h('p', null, testo));
const tabella = (titoli, righe) => h('div', {class: 'tabella aperta', tabindex: 0}, h('table', null, h('thead', null, h('tr', null, titoli.map(t => h('th', {scope: 'col'}, t)))), h('tbody', null, righe.map(r => h('tr', null, r.map(x => h('td', null, x)))))));
const peso = {FAIL: 0, WARN: 1, NOT_CHECKED: 2, PASS: 3}, quando = x => x.cert ? +x.cert.notAfter : Infinity;
const ordina = lista => lista.sort((a, b) => peso[a.esito] - peso[b.esito] || quando(a) - quando(b) || a.titolo.localeCompare(b.titolo, 'it', {numeric: true}));
const giorno = d => d ? d.toLocaleDateString('it-IT', {timeZone: 'UTC'}) : '';
async function sulBanco(certi, scegli) {
  const messi = await metti(certi.map(obj => ({type: 'cert', obj}))); c.scelto = messi.find(f => f.obj === scegli || equal(f.obj.der, scegli.der)) || principale(messi); return messi;
}
const promemoria = lista => scarica('scadenze.ics', report.ics([...new Map(lista.filter(x => x && x.notAfter > new Date()).map(x => [hex(x.der), x])).values()]));

/* ---------- controlli online: emittenti mancanti, CRL e OCSP ---------- */
/* restituisce ciò che non è riuscito; il resto finisce in `prendi`, un foglio alla volta */
async function online(cert, noti, prendi) {
  const guai = [], tutti = [...noti];
  let p;
  for (let giri = 0; ; giri++) {
    p = (await chain.paths(cert, tutti))[0];
    const ultimo = p.certs[p.certs.length - 1], url = chain.issuerUrls(ultimo).find(u => /^https?:/i.test(u));
    if (p.complete || p.suspect || !url || giri > 5) break;
    try {
      const nuovi = (await io.load(await scaricato(url))).items.filter(i => i.type === 'cert' && !tutti.some(x => equal(x.der, i.obj.der)));
      if (!nuovi.length) break;
      for (const n of nuovi) { tutti.push(n.obj); await prendi(n); }
    } catch (e) { guai.push(`Emittente di ${ultimo.name}: ${e.message}`); break; }
  }
  await Promise.all(p.certs.map(async (x, i) => {
    const chi = p.certs[i + 1]; if (!chi || x.selfIssued) return;
    const ocsp = chain.ocspUrls(x).find(u => /^https?:/i.test(u)), crl = chain.crlUrls(x).filter(u => /^https?:/i.test(u)), errori = [];
    if (ocsp) try {
      const obj = x509.parseOcsp(await scaricato(ocsp, {corpo: await x509.buildOcspRequest(x, chi), intestazioni: {'content-type': 'application/ocsp-request'}}));
      if (obj.responses.length) return await prendi({type: 'ocsp', obj});
      errori.push('la risposta OCSP è vuota');
    } catch (e) { errori.push(e.message); }
    for (const url of crl) try {
      const r = (await io.load(await scaricato(url))).items.find(i => i.type === 'crl');
      if (r) return await prendi(r);
      errori.push(`${new URL(url).host} non ha mandato una CRL`);
    } catch (e) { errori.push(e.message); }
    if (errori.length) guai.push(`Revoca di ${x.name}: ${errori.join('; ')}`);
  }));
  return guai;
}
const suWindows = catena => avvio.windows ? nativo('fiducia', {catena: catena.map(x => b64(x.der))}) : null;

/* ---------- server ---------- */
aggancia('server', 'Server', `<div class="layout">
  <form class="panel" id="uModulo" novalidate>
    <div class="field"><label for="uServer">Server, uno per riga: nome, nome:porta o rete</label><textarea id="uServer" rows="6" spellcheck="false" autocomplete="off" placeholder="www.example.it&#10;posta.example.it:993&#10;192.168.1.0/24:443,8443"></textarea></div>
    <details><summary>Opzioni</summary><div class="dentro">
      <div class="coppie"><div class="field"><label for="uAvvio">Protocollo</label><select id="uAvvio"></select></div>
      <div class="field"><label for="uAttesa">Attesa massima, in secondi</label><input type="number" id="uAttesa" min="1" max="60" value="5"></div></div>
      <div class="field"><label for="uNome">Nome da chiedere (SNI), se è diverso</label><input id="uNome" spellcheck="false" autocomplete="off"></div>
      <div class="field"><label for="uClient">Presentati con il certificato</label><select id="uClient"></select></div>
    </div></details>
    <label class="check"><input type="checkbox" id="uRevoca">Controlla anche se sono stati revocati</label>
    <div class="row"><button class="go" id="uVai">Controlla</button><button type="button" id="uFerma" hidden>Ferma</button><span class="avanza" id="uAvanza" role="status"></span></div>
    <p class="error" id="uErrore" role="alert"></p>
  </form>
  <form class="panel" id="uTrova" novalidate>
    <h2>Trova i server di un dominio</h2>
    <p>Ogni certificato pubblico finisce in registri aperti a tutti: crt.sh li cerca e dice quali nomi di un dominio ne hanno uno.</p>
    <div class="field"><label for="uDominio">Dominio</label><input id="uDominio" placeholder="example.it" spellcheck="false" autocomplete="off"></div>
    <div class="row"><button>Aggiungi i nomi all’elenco</button></div>
    <p class="error" id="uTrovaErrore" role="alert"></p>
  </form>
</div>
<div class="panel result largo" id="uEsito" hidden></div>
<div class="panel result largo" id="uEsame" aria-live="polite" hidden></div>`);
opzioni($('uAvvio'), [['', 'Secondo la porta'], ['tls', 'TLS diretto (HTTPS, LDAPS…)'], ['smtp', 'SMTP'], ['imap', 'IMAP'], ['pop3', 'POP3'], ['ftp', 'FTP'], ['ldap', 'LDAP'], ['rdp', 'Desktop remoto'], ['postgres', 'PostgreSQL'], ['mysql', 'MySQL e MariaDB'], ['xmpp', 'XMPP']]);
$('uServer').value = localStorage.getItem('ultracert-server') || '';
let controllati = [], muti = 0, fermo = true;

/* una riga dell'elenco: indirizzo web, nome, IPv4, IPv6 fra quadre o rete, con una o più porte */
function leggiRiga(testo) {
  const m = testo.trim().replace(/^[a-z]+:\/\//i, '').replace(/([^/]*)\/(?!\d{1,2}(:|$)).*/, '$1').match(/^(\[[\da-f:.]+\]|[^\s:[\]/]+)(?:\/(\d{1,2}))?(?::([\d,]+))?$/i);
  if (!m) throw new Error(`Non capisco «${testo}»`);
  const porte = (m[3] || '443').split(',').filter(Boolean).map(Number);
  if (porte.some(p => p < 1 || p > 65535)) throw new Error(`«${testo}»: la porta va da 1 a 65535`);
  let host = [m[1]];
  if (m[2]) {
    const n = m[1].split('.').map(Number), bit = +m[2];
    if (n.length !== 4 || n.some(x => !(x >= 0 && x <= 255)) || bit < 20 || bit > 32) throw new Error(`«${testo}»: serve una rete IPv4 da /20 a /32`);
    const quante = 2 ** (32 - bit), base = Math.floor(n.reduce((a, x) => a * 256 + x, 0) / quante) * quante;
    host = Array.from({length: quante}, (_, i) => base + i).filter((_, i) => bit > 30 || (i && i < quante - 1)).map(x => [24, 16, 8, 0].map(s => Math.floor(x / 2 ** s) % 256).join('.'));
  } else if (!m[1].startsWith('[')) { try { host = [new URL('http://' + m[1]).hostname]; } catch { throw new Error(`«${testo}»: il nome non è valido`); } }
  return host.flatMap(x => porte.map(porta => ({host: x, porta, rete: !!m[2], titolo: x + (porta === 443 ? '' : ':' + porta)})));
}

async function controlla(s, opzioni) {
  const r = await nativo('server', {host: s.host, porta: s.porta, ...opzioni}), mandati = r.catena.map(d => x509.parseCertificate(unb64(d))), cert = mandati[0];
  if (!cert) throw new Error('Il server non ha mandato certificati');
  const noti = [...mandati, ...certificati()], fogli = r.ocsp ? [{type: 'ocsp', obj: x509.parseOcsp(unb64(r.ocsp))}] : [], windows = await suWindows(mandati), guai = [];
  if (windows) noti.push(...windows.catena.map(d => x509.parseCertificate(unb64(d))));
  if (opzioni.revoca) guai.push(...await online(cert, noti, x => { fogli.push(x); if (x.type === 'cert') noti.push(x.obj); }));
  const p = (await chain.paths(cert, noti))[0], di = t => fogli.filter(f => f.type === t).map(f => f.obj);
  const lista = await chain.validate(p, {host: opzioni.nome || s.host, purpose: 'serverAuth', crls: di('crl'), ocsps: di('ocsp')});
  const manca = p.certs[1], problemi = lista.filter(x => x.status === 'FAIL' || x.status === 'WARN');
  if (manca && !manca.selfIssued && !mandati.some(x => equal(x.der, manca.der))) problemi.push({status: 'WARN', title: `Il server non manda la CA intermedia ${manca.name}`, detail: 'Alcuni programmi non riconosceranno il certificato'});
  if (windows && !windows.fidata) for (const t of windows.problemi) if (!problemi.some(x => x.status === 'FAIL')) problemi.push({status: 'FAIL', title: 'Windows non lo accetta: ' + t});
  if (/SSL|TLS 1\.[01]/.test(r.versione)) problemi.push({status: 'FAIL', title: `Il server usa ${r.versione}, che è superato`});
  if (r.avviso) problemi.push({status: 'WARN', title: r.avviso});
  problemi.push(...guai.map(title => ({status: 'NOT_CHECKED', title})));
  problemi.sort((a, b) => peso[a.status] - peso[b.status]);
  return {...s, ...r, cert, mandati, fogli, percorso: p.certs, problemi, esito: problemi[0]?.status || 'PASS', fidata: windows ? windows.fidata : null};
}
$('uModulo').addEventListener('submit', async e => {
  e.preventDefault(); if (!fermo) return;
  $('uErrore').textContent = ''; $('uEsame').hidden = true;
  try {
    const lista = [...new Map(righeDi('uServer').filter(r => !r.startsWith('#')).flatMap(leggiRiga).sort((a, b) => b.rete - a.rete).map(s => [s.titolo, s])).values()], client = del('cert').find(f => f.id === $('uClient').value)?.obj;
    if (!lista.length) throw new Error('Scrivi almeno un server');
    if (lista.length > 20000) throw new Error('Sono troppi: al massimo 20000 indirizzi alla volta');
    localStorage.setItem('ultracert-server', $('uServer').value);
    const come = {avvio: $('uAvvio').value, nome: $('uNome').value.trim(), attesa: (+$('uAttesa').value || 5) * 1000, revoca: $('uRevoca').checked, client: client && {catena: (await c.catenaDi(client, certificati())).map(x => b64(x.der)), chiave: b64(chiaveDi(client).obj.pkcs8)}};
    controllati = []; muti = 0; fermo = false; $('uFerma').hidden = false; $('uVai').disabled = true;
    let fatti = 0, disegnato = 0;
    /* in una rete molti indirizzi sono vuoti: si aspetta meno */
    await molti(lista, 128, async s => {
      if (fermo) return;
      try { controllati.push(await controlla(s, s.rete ? {...come, attesa: Math.min(come.attesa, 2000)} : come)); }
      catch (e) { if (s.rete) muti++; else controllati.push({...s, esito: 'FAIL', problemi: [{status: 'FAIL', title: e.message}]}); }
      $('uAvanza').textContent = `${++fatti} di ${lista.length}`;
      if (performance.now() - disegnato > 400) { disegnato = performance.now(); mostraServer(); }
    });
  } catch (e) { $('uErrore').textContent = e.message; }
  fermo = true; $('uFerma').hidden = true; $('uVai').disabled = false; mostraServer();
});
$('uFerma').addEventListener('click', () => { fermo = true; });
function mostraServer() {
  ordina(controllati); $('uEsito').hidden = !controllati.length && !muti;
  const con = controllati.filter(s => s.cert), conta = e => controllati.filter(s => s.esito === e).length;
  $('uEsito').replaceChildren(h('h2', null, [conta('FAIL') && quanti(conta('FAIL'), 'server con problemi', 'server con problemi'), conta('WARN') && quanti(conta('WARN'), 'con avvertenze', 'con avvertenze'), (conta('PASS') + conta('NOT_CHECKED')) && quanti(conta('PASS') + conta('NOT_CHECKED'), 'a posto', 'a posto')].filter(Boolean).join(', ') || 'Nessun server trovato'),
    ...[muti && h('p', null, `${quanti(muti, 'indirizzo della rete non risponde', 'indirizzi della rete non rispondono')} con un certificato.`),
    con.length && h('div', {class: 'row'}, tasto('Metti tutti sul banco', async () => { const messi = await sulBanco(con.flatMap(s => s.mandati), con[0].cert); c.racconta(messi, []); }), tasto('Elenco per Excel', () => scarica('server.csv', report.csv([['Server', 'Esito', 'Problemi', 'Certificato', 'Emittente', 'Scade il', 'Giorni', 'TLS', 'Cifratura', 'Indirizzo'], ...controllati.map(s => [s.titolo, report.STATUS[s.esito], s.problemi.map(x => x.title).join('; '), s.cert?.name || '', s.cert ? s.cert.issuer.CN || s.cert.issuer.str : '', s.cert ? s.cert.notAfter.toISOString().slice(0, 10) : '', s.cert ? report.daysLeft(s.cert) : '', s.versione || '', s.cifra || '', s.ip || ''])]))), tasto('Promemoria scadenze', () => promemoria(con.map(s => s.cert)))),
    controllati.length && tabella(['Server', 'Esito', 'Certificato', 'Scade il', 'TLS', ''], controllati.map(s => [s.titolo, riga(s.esito, s.problemi[0]?.title || 'A posto', s.problemi.slice(1).map(x => x.title).join('; ')), s.cert ? `${s.cert.name}\n${s.cert.issuer.CN || s.cert.issuer.str}` : '', s.cert ? giorno(s.cert.notAfter) : '', s.versione || '', s.cert ? h('div', {class: 'row'}, tasto('Verifica', async () => { for (const f of s.fogli) await metti([f]); await sulBanco(s.percorso, s.cert); $('vHost').value = $('uNome').value.trim() || s.host; vai('verifica'); }), tasto('Esame', () => esamina(s))) : '']))].filter(Boolean));
}
/* che cosa accetta il server, e che cosa dovrebbe smettere di accettare */
const PESSIME = /NULL|EXPORT|anon|RC4|RC2|_DES_/, VECCHIE = /3DES|IDEA|SEED|^TLS_RSA_/;
async function esamina(s) {
  const dove = $('uEsame'); dove.hidden = false; dove.replaceChildren(h('h2', null, 'Esame di ' + s.titolo), h('p', null, 'Provo tutte le versioni e le cifrature…')); dove.scrollIntoView({block: 'nearest'});
  try {
    const {versioni, gruppi} = await nativo('esame', {host: s.host, porta: s.porta, avvio: s.avvio, nome: $('uNome').value.trim(), attesa: (+$('uAttesa').value || 5) * 1000}), voci = [];
    for (const v of versioni) {
      const sue = v.cifre, attuale = /1\.[23]/.test(v.versione), brutte = sue.filter(x => PESSIME.test(x.nome)), vecchie = sue.filter(x => VECCHIE.test(x.nome) && !PESSIME.test(x.nome)), corti = sue.filter(x => /^DH (\d+)/.test(x.gruppo) && +x.gruppo.match(/\d+/)[0] < 2048);
      const nomi = l => l.map(x => x.nome.replace('TLS_', '')).join(', ');
      voci.push({status: v.incerto && !sue.length ? 'NOT_CHECKED' : sue.length ? !attuale || brutte.length || corti.length ? 'FAIL' : vecchie.length ? 'WARN' : 'PASS' : v.versione === 'TLS 1.3' ? 'WARN' : 'PASS', title: `${v.versione}: ${v.incerto && !sue.length ? 'non si sa' : sue.length ? 'attivo' : 'spento'}`,
        detail: [v.incerto, sue.length && !attuale && 'È superato: va spento', !sue.length && v.versione === 'TLS 1.3' && 'Conviene attivarlo', brutte.length && 'Cifrature non sicure: ' + nomi(brutte), corti.length && 'Scambio Diffie-Hellman troppo corto: ' + corti[0].gruppo, vecchie.length && 'Cifrature da togliere: ' + nomi(vecchie), sue.length && attuale && !brutte.length && !vecchie.length && !corti.length && quanti(sue.length, 'cifratura, sicura', 'cifrature, tutte sicure')].filter(Boolean).join('. ')});
    }
    if (gruppi.length) voci.push({status: 'PASS', title: 'Scambio delle chiavi: ' + gruppi.join(', '), detail: gruppi.some(g => /MLKEM/.test(g)) ? 'Resiste anche ai computer quantistici' : 'Non ancora resistente ai computer quantistici: serve X25519MLKEM768'});
    dove.replaceChildren(h('h2', null, 'Esame di ' + s.titolo), prove(voci), h('details', null, h('summary', null, 'Tutte le cifrature, nell’ordine del server'), tabella(['Versione', 'Cifratura', 'Scambio'], versioni.flatMap(v => v.cifre.map(x => [v.versione, x.nome, x.gruppo || ''])))));
  } catch (e) { dove.replaceChildren(h('h2', null, 'Esame di ' + s.titolo), h('p', {class: 'error'}, e.message)); }
}
$('uTrova').addEventListener('submit', async e => {
  e.preventDefault(); const b = e.submitter, dominio = $('uDominio').value.trim().toLowerCase(); $('uTrovaErrore').textContent = '';
  try {
    if (!/^[^\s/]+\.[^\s/]+$/.test(dominio)) throw new Error('Scrivi un dominio, per esempio example.it');
    b.disabled = true; b.textContent = 'Cerco…';
    const r = await http('https://crt.sh/?output=json&exclude=expired&q=' + encodeURIComponent(dominio), {attesa: 60000});
    if (r.stato !== 200) throw new Error('crt.sh non risponde adesso: riprova fra qualche minuto');
    const gia = new Set(righeDi('uServer')), nomi = [...new Set(r.json().flatMap(x => x.name_value.toLowerCase().split('\n')))].filter(n => !/[*@\s]/.test(n) && (n === dominio || n.endsWith('.' + dominio)) && !gia.has(n)).sort();
    if (!nomi.length) throw new Error('Nessun nome nuovo');
    $('uServer').value = [...righeDi('uServer'), ...nomi].join('\n'); localStorage.setItem('ultracert-server', $('uServer').value); $('uTrovaErrore').textContent = ''; c.racconta([], []); $('uAvanza').textContent = quanti(nomi.length, 'nome aggiunto', 'nomi aggiunti');
  } catch (e) { $('uTrovaErrore').textContent = e.message; }
  b.disabled = false; b.textContent = 'Aggiungi i nomi all’elenco';
});
VISTE.server = () => opzioni($('uClient'), [['', 'Nessuno'], ...del('cert').filter(f => chiaveDi(f.obj)?.obj.pkcs8).map(f => [f.id, f.obj.name])]);

/* ---------- cartelle ---------- */
aggancia('cartelle', 'Cartelle', `<form class="panel" id="kModulo" novalidate>
  <div class="field"><label for="kDove">Cartella in cui cercare certificati e chiavi, comprese quelle che contiene</label><input id="kDove" spellcheck="false" autocomplete="off"></div>
  <div class="row"><button class="go" id="kVai">Cerca</button><button type="button" id="kScegli" hidden>Scegli la cartella</button></div>
  <p class="error" id="kErrore" role="alert"></p>
</form>
<div class="panel result largo" id="kEsito" aria-live="polite" hidden></div>`);
$('kScegli').addEventListener('click', async () => { const via = await nativo('scegli_cartella'); if (via) { $('kDove').value = via; $('kModulo').requestSubmit(); } });
$('kModulo').addEventListener('submit', async e => {
  e.preventDefault(); $('kErrore').textContent = ''; $('kVai').disabled = true; $('kVai').textContent = 'Cerco…';
  try {
    const r = await nativo('cartella', {percorso: $('kDove').value}), trovati = [];
    for (const [i, f] of r.file.entries()) {
      if (i % 50 === 49) await new Promise(fatto => setTimeout(fatto));
      const dati = unb64(f.dati), {items, needsPassword} = await io.load(dati).catch(() => ({items: []})), pieni = items.filter(x => x.obj), certi = pieni.filter(x => x.type === 'cert').map(x => x.obj);
      if (!pieni.length && !needsPassword) continue;
      const cert = certi.find(x => !x.isCA) || certi[0], altri = pieni.length - 1, chiave = pieni.some(x => x.type === 'key'), [esito, frase] = cert ? c.scadenza(cert) : ['PASS', ''];
      trovati.push({titolo: f.percorso, dati, cert, esito: needsPassword && !cert ? 'NOT_CHECKED' : esito, frase, chiave, che: cert ? cert.name + (certi.length > 1 ? `, con ${quanti(certi.length - 1, 'altro certificato', 'altri certificati')}` : '') : needsPassword ? 'Protetto da password' : pieni[0].type === 'key' || pieni[0].type === 'pubkey' ? keys.keyLabel(pieni[0].obj.info) + (altri ? ` e ${altri} altri` : '') : pieni[0].type === 'crl' ? 'CRL di ' + (pieni[0].obj.issuer.CN || pieni[0].obj.issuer.str) : 'Richiesta di ' + pieni[0].obj.name});
    }
    const con = ordina(trovati).filter(x => x.cert);
    $('kEsito').hidden = false;
    $('kEsito').replaceChildren(h('h2', null, trovati.length ? quanti(trovati.length, 'file trovato', 'file trovati') : 'Nessun certificato'), h('p', null, `${quanti(r.cartelle, 'cartella guardata', 'cartelle guardate')}${r.negate ? `, ${r.negate} non accessibili` : ''}.${r.troppi ? ' Mi sono fermato a 5000 file: scegli una cartella più piccola.' : ''}`), ...[
      con.length && h('div', {class: 'row'}, tasto('Elenco per Excel', () => scarica('certificati.csv', report.csv([['File', 'Certificato', 'Emittente', 'Scade il', 'Giorni', 'Con chiave'], ...trovati.map(x => [x.titolo, x.che, x.cert ? x.cert.issuer.CN || x.cert.issuer.str : '', x.cert ? x.cert.notAfter.toISOString().slice(0, 10) : '', x.cert ? report.daysLeft(x.cert) : '', x.chiave ? 'sì' : ''])]))), tasto('Promemoria scadenze', () => promemoria(con.map(x => x.cert)))),
      trovati.length && tabella(['File', 'Contenuto', 'Scade il', ''], trovati.map(x => [x.titolo, riga(x.esito, x.che, [x.frase, x.chiave && x.cert && 'con la chiave'].filter(Boolean).join(', ')), x.cert ? giorno(x.cert.notAfter) : '', tasto('Metti sul banco', async () => { await c.apri(x.dati, x.titolo.split(/[\\/]/).pop()); vai('leggi'); })]))].filter(Boolean));
  } catch (e) { $('kErrore').textContent = e.message; }
  $('kVai').disabled = false; $('kVai').textContent = 'Cerca';
});
VISTE.cartelle = () => {};

/* ---------- archivio di Windows ---------- */
const ARCHIVI = [['My', 'Personale'], ['Root', 'CA radice fidate'], ['CA', 'CA intermedie'], ['TrustedPeople', 'Persone attendibili'], ['TrustedPublisher', 'Autori attendibili'], ['AddressBook', 'Altre persone'], ['WebHosting', 'Hosting web (IIS)'], ['Disallowed', 'Non attendibili']];
/* una chiave che resta in Windows o nella smart card: qui si chiede solo la firma */
const chiaveDiWindows = (cert, dove) => ({kind: 'key', info: cert.key, spki: cert.spki, async signer(nome, dati) {
  const [, tipo, hash] = keys.SIG[nome]; if (!hash) throw new Error('Windows non firma con questa chiave');
  const firma = unb64(await nativo('archivio_firma', {...dove, der: b64(cert.der), tipo, impronta: b64(await keys.digest(hash, dati))}));
  return tipo === 'EC' ? der.seq(der.int(firma.subarray(0, firma.length / 2)), der.int(firma.subarray(firma.length / 2))) : firma;
}});
function windows() {
  aggancia('windows', 'Windows', `<div class="layout">
    <div class="panel"><h2>Archivio dei certificati di Windows</h2>
      <div class="coppie"><div class="field"><label for="wDove">Di chi</label><select id="wDove"><option value="utente">Il tuo utente</option><option value="computer">Il computer</option></select></div><div class="field"><label for="wNome">Archivio</label><select id="wNome"></select></div></div>
      <div class="field"><label for="wCerca">Cerca</label><input id="wCerca" spellcheck="false" autocomplete="off"></div></div>
    <div class="panel"><h2>Aggiungi dal banco</h2>
      <p id="wSenza">Metti sul banco il certificato da aggiungere.</p>
      <div class="field"><label for="wCosa">Certificato</label><select id="wCosa"></select></div>
      <label class="check" id="wEsportabileRiga"><input type="checkbox" id="wEsportabile">La chiave si potrà esportare di nuovo</label>
      <div class="row"><button class="go" id="wMetti" type="button">Aggiungi a questo archivio</button></div></div>
  </div><p class="error" id="wErrore" role="alert"></p><div class="panel result largo" id="wEsito"></div>`);
  opzioni($('wNome'), ARCHIVI);
  const dove = () => ({dove: $('wDove').value, nome: $('wNome').value}), prova = async fai => { $('wErrore').textContent = ''; try { await fai(); } catch (e) { $('wErrore').textContent = e.message; } };
  async function esporta(cert, qui) {
    const password = hex(CERT.rand(16)), r = await io.load(unb64(await nativo('archivio_esporta', {...qui, der: b64(cert.der), password})), password), chiave = r.items.find(i => i.type === 'key');
    if (!chiave) throw new Error('Questa chiave non si può esportare: chi l’ha installata non lo ha permesso. Da «Metti sul banco» puoi comunque usarla per firmare.');
    const messi = await metti([{type: 'cert', obj: cert}, chiave]); c.scelto = principale(messi); vai('converti');
  }
  VISTE.windows = async valido => {
    const con = del('cert'); $('wSenza').hidden = !!con.length; opzioni($('wCosa'), con.map(f => [f.id, `${f.obj.name}${chiaveDi(f.obj)?.obj.pkcs8 ? ', con la chiave' : ''}`]));
    for (const id of ['wCosa', 'wMetti']) $(id).disabled = !con.length;
    $('wEsportabileRiga').hidden = !chiaveDi(con.find(f => f.id === $('wCosa').value)?.obj || {})?.obj.pkcs8;
    await prova(async () => {
      const qui = dove(), cerca = $('wCerca').value.trim().toLowerCase(), voci = await nativo('archivio', qui); if (!valido()) return;
      const righe = ordina(voci.flatMap(v => { try { const cert = x509.parseCertificate(unb64(v.der)), [esito, frase] = c.scadenza(cert); return [{...v, cert, esito, frase, titolo: cert.name}]; } catch { return []; } }).filter(v => !cerca || `${v.cert.subject.str} ${v.cert.issuer.str} ${v.titolo} ${v.cert.san.map(s => s.value)}`.toLowerCase().includes(cerca)));
      $('wEsito').replaceChildren(h('h2', null, quanti(righe.length, 'certificato', 'certificati')), righe.length ? tabella(['Certificato', 'Emesso da', 'Scade il', ''], righe.map(v => [riga(v.esito, v.cert.name, [v.frase, v.chiave && 'con chiave privata'].filter(Boolean).join(', ')), v.cert.issuer.CN || v.cert.issuer.str, giorno(v.cert.notAfter), h('div', {class: 'row'},
        tasto('Metti sul banco', async () => { const messi = await metti([{type: 'cert', obj: v.cert}, ...(v.chiave && !chiaveDi(v.cert) ? [{type: 'key', obj: chiaveDiWindows(v.cert, qui)}] : [])]); c.scelto = principale(messi); vai('leggi'); }),
        v.chiave && tasto('Esporta', () => prova(() => esporta(v.cert, qui))),
        tasto('Togli', () => prova(async () => { if (confirm(`Togliere «${v.cert.name}» dall’archivio di Windows?${v.chiave ? ' Senza il certificato la sua chiave non si potrà più usare.' : ''}`)) { await nativo('archivio_togli', {...qui, der: b64(v.cert.der)}); mostra(); } })))])) : '');
    });
  };
  for (const id of ['wDove', 'wNome', 'wCerca', 'wCosa']) $(id).addEventListener('input', mostra);
  $('wMetti').addEventListener('click', () => prova(async () => {
    const cert = del('cert').find(f => f.id === $('wCosa').value).obj, chiave = chiaveDi(cert)?.obj, password = hex(CERT.rand(16));
    await nativo('archivio_metti', {...dove(), ...(chiave?.pkcs8 ? {pfx: b64(await pkcs.buildPkcs12({certs: [cert], key: chiave, password, friendlyName: cert.name, legacy: true})), password, esportabile: $('wEsportabile').checked} : {der: b64(cert.der)})});
    c.racconta([], []);
  }));
}

/* ---------- Let's Encrypt e le altre CA con ACME (RFC 8555) ---------- */
aggancia('acme', 'Let’s Encrypt', `<div class="layout">
  <form class="panel" id="aModulo" novalidate>
    <p>Un certificato gratuito e riconosciuto da tutti, per i nomi che controlli.</p>
    <div class="field"><label for="aNomi">Nomi, uno per riga</label><textarea id="aNomi" rows="3" spellcheck="false" autocomplete="off" placeholder="www.example.it&#10;*.example.it"></textarea></div>
    <div class="coppie"><div class="field"><label for="aProva">Come dimostri che sono tuoi</label><select id="aProva"><option value="dns-01">Un record DNS</option><option value="http-01">Un file sul sito</option></select></div>
    <div class="field"><label for="aChiave">Chiave</label><select id="aChiave"><option value="P-256">ECDSA P-256</option><option value="RSA-2048">RSA 2048</option></select></div></div>
    <div class="coppie"><div class="field"><label for="aCa">CA</label><select id="aCa"></select></div>
    <div class="field"><label for="aEmail">E-mail (facoltativa)</label><input id="aEmail" type="email" autocomplete="off"></div></div>
    <div class="field" id="aAltraRiga" hidden><label for="aAltra">Indirizzo della directory ACME</label><input id="aAltra" spellcheck="false" placeholder="https://ca.interna.example/acme/directory"></div>
    <label class="check"><input type="checkbox" id="aOk"><span>Accetto le condizioni della CA</span></label>
    <div class="row"><button class="go" id="aVai">Comincia</button></div>
    <p class="error" id="aErrore" role="alert"></p>
  </form>
  <div class="panel result" id="aEsito" aria-live="polite" hidden></div>
</div>`);
opzioni($('aCa'), [['https://acme-v02.api.letsencrypt.org/directory', 'Let’s Encrypt'], ['https://acme-staging-v02.api.letsencrypt.org/directory', 'Let’s Encrypt, di prova'], [ALTRO, 'Un’altra, anche interna']]);
VISTE.acme = () => { $('aAltraRiga').hidden = $('aCa').value !== ALTRO; };
$('aCa').addEventListener('change', mostra);
const b64u = b => b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), sha256 = d => keys.digest('SHA-256', d), testoDi = s => CERT.enc.encode(s), attendi = ms => new Promise(fatto => setTimeout(fatto, ms));
/* un utente nuovo ogni volta: la sua chiave serve solo qui e non viene salvata */
async function acme(directory) {
  const indirizzi = (await http(directory)).json(), coppia = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, false, ['sign', 'verify']), {crv, kty, x, y} = await crypto.subtle.exportKey('jwk', coppia.publicKey), jwk = {crv, kty, x, y};
  if (!indirizzi.newOrder) throw new Error('Questo indirizzo non è di una CA con ACME');
  let kid, nonce;
  const chiedi = async (url, dati, ancora = true) => {
    nonce ||= (await http(indirizzi.newNonce, {metodo: 'HEAD'})).intestazioni['replay-nonce'];
    const testa = b64u(testoDi(JSON.stringify({alg: 'ES256', nonce, url, ...(kid ? {kid} : {jwk})}))), corpo = dati === undefined ? '' : b64u(testoDi(JSON.stringify(dati))), firma = await crypto.subtle.sign({name: 'ECDSA', hash: 'SHA-256'}, coppia.privateKey, testoDi(`${testa}.${corpo}`));
    const r = await http(url, {corpo: testoDi(JSON.stringify({protected: testa, payload: corpo, signature: b64u(new Uint8Array(firma))})), intestazioni: {'content-type': 'application/jose+json'}});
    nonce = r.intestazioni['replay-nonce'];
    if (r.stato < 400) return r;
    const guaio = (() => { try { return r.json(); } catch { return {}; } })();
    if (ancora && /badNonce/.test(guaio.type)) return chiedi(url, dati, false);
    throw new Error(`La CA dice di no: ${[guaio.detail, ...(guaio.subproblems || []).map(s => s.detail)].filter(Boolean).join('; ') || 'errore ' + r.stato}`);
  };
  /* finché la CA ci lavora si chiede ogni due secondi, al massimo per due minuti */
  const aspetta = async url => { for (let i = 0; i < 60; i++) { const r = (await chiedi(url)).json(); if (!/^(pending|processing)$/.test(r.status)) return r; await attendi(i ? 2000 : 300); } throw new Error('La CA non ha finito in tempo: riprova'); };
  return {chiedi, aspetta, indirizzi, impronta: b64u(await sha256(testoDi(JSON.stringify(jwk)))), async iscrivi(email) { kid = (await chiedi(indirizzi.newAccount, {termsOfServiceAgreed: true, ...(email && {contact: ['mailto:' + email]})})).intestazioni.location; }};
}
$('aModulo').addEventListener('submit', async e => {
  e.preventDefault(); $('aErrore').textContent = ''; $('aEsito').hidden = true; $('aVai').disabled = true;
  try {
    const nomi = [...new Set(righeDi('aNomi').flatMap(r => r.split(/[\s,;]+/)).map(n => n.toLowerCase()))], tipo = $('aProva').value, altra = $('aCa').value === ALTRO, directory = altra ? $('aAltra').value.trim() : $('aCa').value;
    if (!nomi.length) throw new Error('Scrivi almeno un nome');
    const storto = nomi.find(n => !/^(\*\.)?[^\s*/:]+\.[^\s*/:.\d]+$/.test(n)); if (storto) throw new Error(`«${storto}»: serve un nome completo, per esempio www.example.it`);
    if (tipo === 'http-01' && nomi.some(n => n.startsWith('*'))) throw new Error('Per un nome con * serve il record DNS');
    if (!$('aOk').checked) throw new Error('Per continuare bisogna accettare le condizioni della CA');
    const ca = await acme(directory); await ca.iscrivi($('aEmail').value.trim());
    const r = await ca.chiedi(ca.indirizzi.newOrder, {identifiers: nomi.map(value => ({type: 'dns', value}))}), ordine = {url: r.intestazioni.location, ...r.json()}, sfide = [];
    for (const url of ordine.authorizations) {
      const a = (await ca.chiedi(url)).json(); if (a.status === 'valid') continue;
      const s = a.challenges.find(x => x.type === tipo); if (!s) throw new Error(`La CA non accetta questa prova per ${a.identifier.value}`);
      const valore = `${s.token}.${ca.impronta}`, dns = tipo === 'dns-01';
      sfide.push({url, prova: s.url, nome: a.identifier.value, dove: dns ? '_acme-challenge.' + a.identifier.value : `http://${a.identifier.value}/.well-known/acme-challenge/${s.token}`, valore: dns ? b64u(await sha256(testoDi(valore))) : valore, dns});
    }
    mostraSfide(ca, ordine, sfide, nomi, altra);
  } catch (e) { $('aErrore').textContent = e.message; }
  $('aVai').disabled = false;
});
async function visibile(s) {
  if (!s.dns) return new TextDecoder().decode((await http(s.dove)).dati).trim() === s.valore;
  return ((await http(`https://dns.google/resolve?type=TXT&name=${encodeURIComponent(s.dove)}`)).json().Answer || []).some(r => r.data.replace(/"/g, '') === s.valore);
}
function mostraSfide(ca, ordine, sfide, nomi, interna) {
  const errore = h('p', {class: 'error', role: 'alert'}), chiave = $('aChiave').value;
  const finisci = async controllare => {
    errore.textContent = ''; const tasti = $('aEsito').querySelectorAll('button'); tasti.forEach(b => { b.disabled = true; });
    try {
      if (controllare) for (const s of sfide) if (!await visibile(s).catch(() => false)) throw new Error(`${s.dove} non si vede ancora da Internet. ${s.dns ? 'Un record nuovo può metterci qualche minuto' : 'Controlla che il file si apra'}: riprova fra poco, un tentativo a vuoto con la CA fa perdere tempo.`);
      for (const s of sfide) await ca.chiedi(s.prova, {});
      for (const s of sfide) { const a = await ca.aspetta(s.url); if (a.status !== 'valid') throw new Error(`${s.nome}: ${a.challenges.map(x => x.error?.detail).filter(Boolean).join('; ') || 'la prova non è riuscita'}. Ricomincia da capo.`); }
      const coppia = await keys.generate(chiave), csr = await x509.buildCsr({subject: [['CN', nomi[0]]], san: nomi.map(value => ({type: 'DNS', value}))}, coppia);
      await ca.aspetta(ordine.url); await ca.chiedi(ordine.finalize, {csr: b64u(csr.der)});
      const fine = await ca.aspetta(ordine.url); if (!fine.certificate) throw new Error(fine.error?.detail || 'La CA non ha emesso il certificato');
      const {items} = await io.load((await ca.chiedi(fine.certificate)).dati), messi = await metti(items); await metti([{type: 'key', obj: coppia}], true);
      c.scelto = principale(messi); $('aEsito').hidden = true; c.racconta(messi, []); vai('converti');
    } catch (e) { errore.textContent = e.message; tasti.forEach(b => { b.disabled = false; }); }
  };
  $('aEsito').replaceChildren(h('h2', null, sfide.length ? sfide[0].dns ? 'Crea questi record DNS' : 'Metti questi file sul sito' : 'I nomi sono già verificati'), ...sfide.map(s => h('div', {class: 'sfida'}, h('p', null, s.dns ? 'TXT ' : '', h('code', null, s.dove)), h('p', null, s.dns ? 'Valore ' : 'Contenuto ', h('code', null, s.valore)), h('div', {class: 'row'}, tasto('Copia il valore', () => c.copia(s.valore)), !s.dns && tasto('Scarica il file', () => scarica(s.dove.split('/').pop(), s.valore))))),
    h('div', {class: 'row'}, tasto(sfide.length ? 'Fatto, chiedi il certificato' : 'Chiedi il certificato', () => finisci(!interna), 'go'), !interna && sfide.length > 0 && tasto('Salta il controllo', () => finisci(false))), errore, sfide.length > 0 && h('p', null, 'Dopo puoi cancellarli.' + (interna ? '' : ` Prima di rivolgermi alla CA controllo che si vedano${sfide[0].dns ? ', con il DNS pubblico di Google' : ''}.`)));
  $('aEsito').hidden = false; $('aEsito').scrollIntoView({block: 'nearest'});
}

/* ---------- verifica, revoca e firma, con la rete ---------- */
const {verifica, revoca} = VISTE, guai = h('p', {class: 'error', role: 'alert'});
const completa = async () => {
  const cert = c.scelto.obj; guai.textContent = '';
  const errori = await online(cert, certificati(), f => metti([f]));
  mostra(); guai.textContent = errori.join('\n');
};
$('v-verifica').querySelector('.panel').append(h('div', {class: 'row'}, tasto('Completa e controlla online', completa, 'go')), guai);
VISTE.verifica = async valido => {
  if ($('vTitolo').textContent !== c.scelto.obj.name) guai.textContent = '';
  await verifica(valido); if (!valido()) return;
  const w = await suWindows(c.catena().certs); if (!w || !valido()) return;
  $('vProve').querySelector('h2').after(prove([{status: w.fidata ? 'PASS' : 'FAIL', title: w.fidata ? 'Windows si fida di questo certificato' : 'Windows non si fida di questo certificato', detail: w.problemi.join('; ') || (w.fidata ? '' : w.codice)}]));
};
VISTE.revoca = async valido => {
  await revoca(valido); if (!valido() || c.scelto?.tipo !== 'cert' || c.scelto.obj.selfIssued) return;
  $('rOcsp').children[1].replaceWith(h('div', {class: 'row'}, tasto('Controlla adesso online', async () => { await completa(); vai('verifica'); }, 'go')));
};
$('sSeparataRiga').after(h('label', {class: 'check', id: 'sMarcaRiga'}, h('input', {type: 'checkbox', id: 'sMarca'}), 'Aggiungi una marca temporale'), h('div', {class: 'field', id: 'sServizioRiga'}, h('label', {for: 'sServizio'}, 'Servizio di marcatura'), h('input', {id: 'sServizio', value: 'http://timestamp.digicert.com', list: 'sServizi', spellcheck: false}), h('datalist', {id: 'sServizi'}, ['http://timestamp.digicert.com', 'http://timestamp.sectigo.com', 'http://rfc3161timestamp.globalsign.com/advanced'].map(u => new Option(u)))));
const {firma} = VISTE;
VISTE.firma = valido => { firma(valido); $('sMarcaRiga').hidden = $('sChiRiga').hidden; $('sServizioRiga').hidden = $('sChiRiga').hidden || !$('sMarca').checked; };
$('sMarca').addEventListener('change', mostra);
agganci.firmato = async (file, base) => {
  if (!$('sMarca').checked) return file;
  /* dopo l'aggiunta le firme possono cambiare ordine: la nuova è quella che prima non c'era */
  const i = file.signers.findIndex(s => !base?.signers.some(p => equal(p.signature, s.signature)));
  const risposta = cms.parseCms(await scaricato($('sServizio').value.trim(), {corpo: await cms.stampRequest(file.signers[i].signature), intestazioni: {'content-type': 'application/timestamp-query'}}));
  return cms.addStamp(file, i, risposta);
};

/* ---------- avvio e chiusura ---------- */
window.ultracertChiudi = () => nativo('chiudi', {si: dispatchEvent(new Event('beforeunload', {cancelable: true})) || confirm('Le chiavi appena create non sono ancora state scaricate: chiudendo si perdono. Chiudo lo stesso?')});
const avvio = await nativo('avvio');
if (avvio.windows) { windows(); $('kScegli').hidden = false; }
$('kDove').value = avvio.casa;
for (const f of avvio.file) await c.apri(unb64(f.dati), f.nome);
if (!location.hash) vai(avvio.file.length ? 'leggi' : 'server'); else mostra();
};
