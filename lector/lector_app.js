/* Lector de Informes de Acros (acrosfi.es/lector). La interfaz de la muestra de Acros 11 (cerrada el 08/12/2026), montada en Acros 8.
   Todo ocurre en el navegador: el PDF se lee aquí y no se sube a ningún sitio. Lo que decide el panel (Web → «Lector de Informes»)
   lo escribe el servidor en la página (window.LECTOR_CONFIG), y la entrada ya viene escrita en el HTML (la IA lee sin ejecutar).
   Dos modos: «web» (la página pública) y «renta» (dentro del panel: la pantalla «Para la renta» de un informe entregado; el PDF
   lo manda el panel, que es quien lo ha bajado con la sesión del asesor). */
(function () {
  'use strict';
  const B = window.BuscadorCT, L = window.LectorCT;
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s === null || s === undefined ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const guardar = (k, v) => { try { localStorage.setItem('acros_lector.' + k, JSON.stringify(v)); } catch (e) { /* sin almacenamiento */ } };   // solo «Cifras clave»: lo que marca cada cual en su navegador
  const leer = (k, d) => { try { const v = localStorage.getItem('acros_lector.' + k); return v ? JSON.parse(v) : d; } catch (e) { return d; } };
  const C = window.LECTOR_CONFIG || {};
  if (C.editar) return;                          // en «Editar la web» la página se queda quieta: solo se cambian sus textos
  const MODO = C.modo === 'renta' ? 'renta' : 'web';
  const WEB = '';                                // en acrosfi.es los enlaces van relativos (/inicio, /simulador…)
  const SIMULACROS = C.simulacros_url || '/simulador';
  const TEL = C.telefono || '668 17 00 20';

  const LOGO = '<svg viewBox="10 10 960 767" aria-hidden="true"><g transform="translate(0 787) scale(.1 -.1)"><path d="M4865 7763 c-136 -13 -249 -51 -358 -122 -136 -89 -225 -199 -414 -506 -44 -71 -135 -218 -202 -325 -132 -209 -165 -262 -346 -555 -202 -325 -235 -378 -505 -815 -145 -234 -302 -488 -350 -565 -48 -77 -124 -201 -170 -275 -46 -74 -111 -180 -145 -235 -118 -191 -380 -612 -605 -970 -124 -198 -285 -454 -357 -570 -188 -302 -299 -482 -369 -593 -58 -94 -180 -289 -309 -497 -604 -975 -605 -976 -627 -1103 -24 -140 32 -293 146 -399 75 -71 159 -109 274 -124 51 -6 1565 -9 4432 -7 l4355 3 65 23 c132 48 217 124 276 247 57 118 56 252 -1 382 -20 45 -119 212 -395 663 -42 69 -135 222 -207 340 -72 118 -166 272 -209 342 -44 70 -116 187 -160 260 -170 278 -543 883 -804 1303 -48 77 -154 248 -235 380 -179 290 -420 677 -620 995 -129 205 -447 719 -525 850 -15 25 -62 101 -105 170 -43 69 -175 285 -293 480 -118 195 -277 456 -352 580 -199 329 -205 337 -299 430 -90 90 -168 138 -287 178 -78 27 -215 43 -299 35z m212 -383 c127 -59 126 -56 585 -810 69 -113 161 -261 203 -330 126 -202 224 -361 365 -590 72 -118 160 -260 194 -315 35 -55 130 -207 211 -338 166 -268 160 -242 82 -330 l-42 -48 -160 188 c-219 257 -244 283 -290 304 -104 48 -154 20 -287 -161 -57 -78 -137 -187 -178 -244 -42 -56 -87 -117 -101 -135 l-25 -32 -105 128 c-57 70 -128 160 -158 198 -187 242 -238 284 -324 271 -56 -9 -87 -34 -171 -139 -349 -436 -408 -507 -417 -507 -9 0 -163 197 -376 482 -103 138 -167 178 -256 164 -77 -13 -115 -49 -362 -341 -55 -65 -126 -149 -159 -187 l-59 -69 -24 23 c-40 37 -173 205 -173 218 0 11 128 223 293 485 28 44 92 148 142 230 51 83 140 227 200 320 59 94 186 296 283 450 96 154 185 296 197 315 12 19 54 85 92 145 285 452 336 527 397 583 121 111 280 139 423 72z m-968 -3004 c112 -141 221 -272 241 -290 24 -21 53 -36 79 -41 77 -13 109 13 306 243 358 417 338 396 355 375 8 -10 110 -134 227 -275 233 -281 252 -296 337 -283 53 9 97 55 274 280 73 94 158 200 188 237 l55 68 72 -84 c40 -45 115 -134 167 -197 52 -63 120 -140 151 -171 54 -56 58 -58 108 -58 32 0 65 7 83 18 16 9 73 70 125 135 l96 119 69 -109 c63 -98 474 -761 638 -1028 37 -60 185 -301 330 -535 144 -234 287 -465 318 -515 125 -205 347 -570 532 -875 108 -179 257 -423 330 -543 87 -144 134 -232 137 -256 6 -44 -14 -89 -53 -120 l-27 -21 -4348 0 -4349 0 -38 34 c-34 32 -37 39 -37 88 0 46 7 66 49 139 78 134 486 801 731 1194 34 55 149 240 255 410 106 171 225 362 265 425 40 63 128 203 195 310 67 107 178 283 245 390 67 107 232 371 365 585 133 215 249 400 257 413 19 30 14 34 179 -164 83 -99 146 -167 165 -174 36 -15 132 -9 155 11 9 8 84 95 167 194 82 99 192 231 244 293 l94 112 32 -38 c18 -22 124 -154 236 -296z"/></g></svg>';
  const ICO = {
    candado: '<svg class="lc-ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"></rect><path d="M8 11V7a4 4 0 0 1 8 0v4"></path></svg>',
    barras: '<svg class="lc-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 19h16"></path><path d="M7 15V9"></path><path d="M12 15V5"></path><path d="M17 15v-3"></path></svg>',
    persona: '<svg class="lc-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"></circle><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"></path></svg>',
    libro: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 6.5C10 5 7.5 4.5 4 4.5v13c3.5 0 6 .5 8 2 2-1.5 4.5-2 8-2v-13c-3.5 0-6 .5-8 2z"></path><path d="M12 6.5v13"></path></svg>',
    subir: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 16V4"></path><path d="M7 9l5-5 5 5"></path><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"></path></svg>',
    alerta: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10.3 4.2 2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z"></path><path d="M12 9.5v4.5"></path><path d="M12 17.5h.01"></path></svg>',
  };

  // ---------- Interruptores. En Acros los da el panel; en la muestra se cambian desde la hoja de abajo a la derecha.
  const SECCIONES = [
    ['renta', 'Para la renta', 'Renta', 'Las cifras que van a la declaración, casilla a casilla'],
    ['buscar', 'Buscar una cifra', 'Buscar', 'Pedir cualquier cifra, escribiéndola o con campos'],
    ['cifras', 'Cifras clave', 'Cifras', 'El catálogo de cifras, para marcar las que interesan'],
    ['radiografia', 'Radiografía', 'Radiogr.', 'Lo que el informe cuenta sin que se le pregunte'],
    ['comprobaciones', 'Comprobaciones', 'Comprob.', 'Si el informe cuadra, y sus 39 líneas'],
    ['comparar', 'Comparar años', 'Comparar', 'Dos informes, concepto a concepto'],
  ];
  const SW = Object.assign({ lector: true, renta: true, buscar: true, cifras: true, radiografia: true, comprobaciones: true, comparar: true }, C.secciones || {},
    { hacia_simulacros: !!C.hacia_simulacros, guia: !!(C.guia && C.guia.url), otras: !!(C.aviso && C.aviso.activo) });
  // El enlace a una guía que sale arriba de «Para la renta». Lo elige el panel entre los artículos publicados (si no lo está, no sale).
  const GUIA = C.guia || { texto: '', url: '' };
  const enlaceGuia = () => (SW.guia && GUIA.texto && /^(https?:\/\/|\/)/.test(GUIA.url)
    ? `<p class="lc-guia"><span class="circ">${ICO.libro}</span><a href="${esc(GUIA.url)}" target="_blank" rel="noopener">${esc(GUIA.texto)}</a></p>` : '');   // en otra pestaña, para no perder las cifras
  const activas = () => SECCIONES.filter(([k]) => SW[k]);

  // ---------- Informes de otras plataformas. Si alguien sube el informe fiscal de un exchange (el de Bit2Me, por ejemplo), se le
  // avisa de que con él rellenaría mal la renta. En Acros, cómo es el informe de cada plataforma lo da el panel (Automatizaciones,
  // junto a sus archivos de movimientos: solo la huella, nunca el archivo) y se comprueba aquí, en el navegador. En la muestra
  // basta el nombre de la plataforma en las dos primeras páginas. Lo que es de CoinTracking o de otro programa fiscal (Koinly y
  // similares, que sí pueden juntar todas las plataformas) no lleva este aviso.
  // (la lista la da el panel: Automatizaciones → «Reconocer archivos», tipo «Informe fiscal del exchange»; aquí se compara en el navegador)
  const PROGRAMAS = ['koinly', 'cointracker', 'blockpit', 'accointing', 'coinledger', 'waltio', 'crypto tax calculator', 'cryptotaxcalculator', 'zenledger', 'taxbit', 'divly'];
  const AVISO_OTRA = (C.aviso && C.aviso.texto) || 'Si rellenas la renta con la información de este informe, estarás rellenando información incorrecta. Asegúrate de realizar un informe FIFO completo entre todas tus plataformas para poder rellenar la información correctamente. Evita cometer errores con Hacienda.';
  const normal = (t) => String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\s+/g, ' ');
  const HUELLAS = (Array.isArray(C.huellas) ? C.huellas : []).filter((h) => h && h.plataforma && Array.isArray(h.textos))
    .map((h) => ({ plataforma: String(h.plataforma), textos: h.textos.map(normal).map((x) => x.trim()).filter(Boolean) })).filter((h) => h.textos.length);
  function plataformaDe(texto) {
    const t = normal(texto);
    if (!t || t.includes('cointracking') || PROGRAMAS.some((p) => t.includes(p))) return null;
    let mejor = null;      // si salen varias, la que más se repite (la suya va en las cabeceras y los pies)
    for (const h of HUELLAS) {
      if (!h.textos.every((x) => t.includes(x))) continue;
      const veces = t.split(h.textos[0]).length - 1, pos = t.indexOf(h.textos[0]);
      if (!mejor || veces > mejor.veces || (veces === mejor.veces && pos < mejor.pos)) mejor = { plataforma: h.plataforma, veces, pos };
    }
    return mejor ? mejor.plataforma : null;
  }

  const E = {
    informes: [], activo: 0, pestana: null, progreso: '',
    consulta: { apartado: 'operaciones' }, texto: '', entendido: null, verFilas: false, masFiltros: false,
    perfil: leer('perfil', ['op.resultado', 'fut.resultado', 'ing.staking', 'ing.airdrops', 'ing.intereses']),
    moneda: 'BTC', detalle: 'moneda', umbral: 0, verMonedas: 5, cmpA: 0, cmpB: 1,
    otro: null,      // otro: el informe de otra plataforma que se acaba de subir ({ plataforma, archivo })
  };
  const inf = () => E.informes[E.activo];
  // Las casillas de la renta: las de «Final del servicio» (Automatizaciones), si no, las de Acros 11
  const CASILLAS = (Array.isArray(C.casillas) && C.casillas.length ? C.casillas : B.DESTINOS_RENTA)
    .filter((d) => d && d.id && Array.isArray(d.claves)).map((d) => ({ id: String(d.id), nombre: String(d.nombre || ''), base: String(d.base || ''), casillas: String(d.casillas || ''), claves: d.claves.map(String), confirmada: d.confirmada !== false }));
  // pdf.js y el informe de ejemplo se cargan al hacer falta (la página pesa poco al entrar)
  const cargarScript = (src) => new Promise((ok, mal) => { const x = document.createElement('script'); x.src = src; x.onload = ok; x.onerror = () => mal(new Error('No se pudo cargar ' + src)); document.head.appendChild(x); });
  let pdfjsListo = null, ejemploListo = null;
  function cargarPdfjs() {
    if (window.pdfjsLib) return Promise.resolve();
    if (!pdfjsListo) pdfjsListo = cargarScript(C.pdfjs || '/lector/pdf.min.js').then(() => { window.pdfjsLib.GlobalWorkerOptions.workerSrc = C.pdfjs_worker || '/lector/pdf.worker.min.js'; });
    pdfjsListo.catch(() => { pdfjsListo = null; });
    return pdfjsListo;
  }
  function cargarEjemplo() {
    if (window.EJEMPLO_CT) return Promise.resolve();
    if (!ejemploListo) ejemploListo = cargarScript(C.ejemplo || '/lector/ejemplo.js');
    ejemploListo.catch(() => { ejemploListo = null; });
    return ejemploListo;
  }

  const FUENTE = { impreso: 'Impreso en el PDF', suma_impresos: 'Suma de cifras impresas', suma_filas: 'Suma de filas', mixta: 'Impreso y calculado', recuento: 'Recuento de filas' };
  const pild = (f) => (f ? `<span class="lc-fuente ${f === 'impreso' ? 'impreso' : f === 'suma_impresos' ? 'sumado' : 'calc'}">${FUENTE[f] || esc(f)}</span>` : '');
  const color = (r) => (r.unidad !== 'EUR' ? '' : r.valor < 0 ? 'neg' : r.valor > 0 && r.consulta && (r.consulta.cifra === 'resultado' || /gp$/.test(r.consulta.clave || '')) ? 'pos' : '');
  const cls = (v) => (v > 0 ? 'pos' : v < 0 ? 'neg' : '');
  const valor = (v, unidad) => (v === null || v === undefined ? 'sin dato' : unidad === 'EUR' ? B.eur(v) + ' €' : unidad === 'unidades' ? B.eur(v, 8) : B.eur(v, 0));
  const pags = (p) => (!p || !p.length ? '' : p.length === 1 ? `pág. ${p[0]}` : p.length <= 4 ? `págs. ${[...new Set(p)].join(', ')}` : `págs. ${p[0]} a ${p[p.length - 1]}`);
  const nombreCorto = (i) => (i.ejemplo ? 'Informe de ejemplo' : (i.archivo || 'Informe').replace(/\.pdf$/i, '').replace(/^[0-9a-f]{8}-/, '').replace(/_/g, ' ').slice(0, 40));

  // ---------- Carga de PDF (se leen dentro de la página: no se suben a ningún sitio) ----------
  const progreso = (t) => { E.progreso = t; const p = $('#progreso'); if (p) p.textContent = t; };
  async function cargar(files) {
    if (!SW.lector || !files.length) return;
    E.otro = null;
    try { progreso('Preparando el lector…'); await cargarPdfjs(); }
    catch (e) { progreso('No se ha podido abrir el lector. Comprueba la conexión y vuelve a intentarlo.'); return; }
    for (const f of files) {
      try {
        progreso(`Leyendo ${f.name}…`);
        const buf = await f.arrayBuffer();
        const t = Date.now();
        const r = await L.leerInforme(buf, {
          nombre: f.name,
          progreso: (n, total) => { if (n % 12 === 0 || n === total) progreso(`Leyendo ${f.name}: página ${n} de ${total}`); },
          pausa: () => new Promise((ok) => setTimeout(ok)),
        });
        if (!r.es_informe_cointracking) {
          const p = SW.otras ? plataformaDe(r.texto_inicio) : null;
          if (p) { E.otro = { plataforma: p, archivo: f.name }; progreso(''); }
          else progreso(`${f.name} no es un informe fiscal de CoinTracking. Prueba con el PDF «Informe fiscal» o «Tax report».`);
          continue;
        }
        if (E.informes.length === 1 && E.informes[0].ejemplo) E.informes = [];
        E.informes.push(r);
        E.activo = E.informes.length - 1;
        progreso(`${f.name}: ${r.paginas} páginas leídas en ${((Date.now() - t) / 1000).toFixed(1)} s.`);
      } catch (e) {
        progreso(`No hemos podido leer ${f.name}. Comprueba que es el PDF del informe fiscal y vuelve a intentarlo.`);
      }
    }
    E.cmpA = 0; E.cmpB = Math.min(1, E.informes.length - 1); E.verFilas = false; E.verMonedas = 5;
    pintar();
  }
  if ($('#archivo')) $('#archivo').addEventListener('change', (e) => { cargar([...e.target.files]); e.target.value = ''; });
  ['dragenter', 'dragover'].forEach((ev) => document.addEventListener(ev, (e) => { if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) { e.preventDefault(); document.body.classList.add('soltando'); } }));
  ['dragleave', 'drop'].forEach((ev) => document.addEventListener(ev, (e) => { if (ev === 'drop' || !e.relatedTarget) document.body.classList.remove('soltando'); }));
  document.addEventListener('drop', (e) => { if (!e.dataTransfer || !e.dataTransfer.files.length) return; e.preventDefault(); if (MODO === 'web') cargar([...e.dataTransfer.files].filter((f) => /pdf$/i.test(f.name))); });

  // ---------- Arriba no hay cabecera: el logo y el nombre, sobre la página; en medio, las dos herramientas
  // (con la raya bajo la que se está viendo; SimulAcros solo si el panel lo tiene encendido); a la derecha, «Hablar con un asesor».
  // Si SimulAcros adopta este formato, lleva arriba lo mismo, con la raya bajo su nombre.
  function pintarCabecera() {
    if (MODO === 'renta') {   // dentro del panel: la cabecera del panel, con «Volver»
      const R = C.renta || {}, i = inf();
      const sub = (R.cliente ? R.cliente + (i ? ', ejercicio ' + i.ejercicio : '') + '. ' : '') + (i ? (R.archivo || i.archivo || 'Informe') + ', ' + i.paginas + ' páginas. ' : '') + 'Solo lo ve el equipo; el cliente ve las dos frases.';
      $('#cab').innerHTML = `<div class="lc-pcab"><button type="button" class="volver" data-accion="volver">‹ ${esc(R.volver || 'Volver')}</button><h1>Para la renta</h1><p>${esc(sub)}</p></div>`;
      return;
    }
    if ($('#cab').dataset.ssr === '1') return;   // la escribe el servidor, con lo que diga el panel
    const dos = SW.lector && SW.hacia_simulacros;
    $('#cab').innerHTML = `<div class="lc-cab-in"><a class="lc-logo" href="${WEB}/inicio" aria-label="Acros, ir al inicio">${LOGO}<b>ACROS</b></a>
      <nav class="lc-donde${dos ? '' : ' sola'}" aria-label="Herramientas de Acros"><span aria-current="page">Lector de Informes</span>${dos ? `<a href="${SIMULACROS}">SimulAcros</a>` : ''}</nav>
      <a class="lc-asesor" href="${WEB}/empieza-aqui">${ICO.persona.replace('lc-ico', '')}Hablar con un asesor</a></div>`;
  }

  // ---------- Entrada: todavía no hay informe ----------
  // La escribe el servidor en el HTML (titular, frase, garantías, la zona de subida, quien ya es cliente y «Cómo funciona»), con
  // los textos de «Editar la web»: es lo que lee la IA, que no ejecuta el script. Aquí se guarda tal cual para volver a ella
  // («Empezar de nuevo»); si alguien sube el informe fiscal de un exchange, la zona de subida se cambia por el aviso.
  const ENTRADA = (() => { const v = $('#vista'); return v && v.dataset.ssr === '1' ? v.innerHTML : ''; })();
  function vistaEntrada() {
    if (!E.otro) return ENTRADA;
    const t = document.createElement('template'); t.innerHTML = ENTRADA;
    const zona = t.content.querySelector('#soltar');
    if (zona) zona.outerHTML = `<section class="lc-subir otro" id="soltar">
          <div class="lc-col" style="gap:8px" role="alert" id="aviso-otra"><span class="lc-tit-otra">${ICO.alerta}Has subido un informe de ${esc(E.otro.plataforma)}</span><span class="lc-aviso-txt">${esc(AVISO_OTRA)}</span></div>
          <div class="lc-elige">
            <a class="lc-btn naranja ancho" href="${WEB}/empieza-aqui">Hablar con un asesor</a>
            <span class="lc-progreso" id="progreso" aria-live="polite">${esc(E.progreso)}</span>
            <span class="lc-nota">o <button type="button" class="lc-enlace" data-accion="elegir">sube otro informe</button></span>
          </div>
        </section>`;
    return t.innerHTML;
  }

  // ---------- Resultado: las dos cifras, y debajo lo que el panel tenga encendido ----------
  function vistaResultado() {
    const i = inf(), rc = B.resumenCliente(i, 'es'), e = (v) => B.eur(v);
    const informes = `<div class="lc-fila lc-entre"><div class="lc-fila">${E.informes.map((x, n) => `<button type="button" class="lc-chip" data-i="${n}" aria-pressed="${n === E.activo}">${esc(nombreCorto(x))} (${x.ejercicio})</button>`).join('')}
        <button type="button" class="lc-btn borde peq" data-accion="elegir">Añadir otro informe</button></div>
        <button type="button" class="lc-enlace" data-accion="reiniciar">Empezar de nuevo</button></div>
        <span class="lc-progreso" id="progreso" aria-live="polite" ${E.progreso ? '' : 'hidden'}>${esc(E.progreso)}</span>`;
    let cab;
    if (!rc.ok) cab = `<div class="lc-res-cab"><div class="tit"><span class="frase">Este informe del ejercicio ${i.ejercicio} no trae el resumen de la página 2, así que no podemos darte las dos cifras.</span></div></div>`;
    else {
      const r = rc.resultado, pag = rc.origen && rc.origen.resultado ? rc.origen.resultado.pagina : 2;
      const tit = r ? `<span class="frase">En el ejercicio ${rc.ejercicio} ${r > 0 ? 'ganaste' : 'perdiste'}</span><span class="lc-grande" id="cifra-resultado">${e(Math.abs(r))} €</span><span class="frase">con tus operaciones</span>`
        : `<span class="frase">En el ejercicio ${rc.ejercicio} no ganaste ni perdiste nada con tus operaciones</span><span class="lc-grande" id="cifra-resultado">0,00 €</span>`;
      const tot = rc.ingresos ? `<div class="tot"><div><span>Ingresaste criptos por valor de</span><b>${e(rc.ingresos)} €</b></div>${rc.staking ? `<div><span>De ellos, por staking</span><b>${e(rc.staking)} €</b></div>` : ''}</div>` : '';
      cab = `<div class="lc-res-cab"><div class="tit">${tit}<p class="lc-pie" style="margin-top:8px">Son las cifras impresas en la página ${pag} de tu informe.</p></div>${tot}</div>`;
    }
    const avisos = i.avisos && i.avisos.length ? `<p class="lc-aviso">Hay ${i.avisos.length === 1 ? 'una cosa' : i.avisos.length + ' cosas'} que revisar en este informe${SW.comprobaciones ? ': están en «Comprobaciones»' : '. Coméntalo con un asesor'}.</p>` : '';
    const act = activas();
    if (!act.some(([k]) => k === E.pestana)) E.pestana = act.length ? act[0][0] : null;
    const tabs = act.length ? `<nav class="lc-tabs" aria-label="Qué quieres ver">${act.map(([k, largo, corto]) => `<button type="button" class="lc-tab" data-p="${k}" ${k === E.pestana ? 'aria-current="page"' : ''}><span class="largo">${largo}</span><span class="corto">${corto}</span></button>`).join('')}</nav>` : '';
    const sec = E.pestana ? `<section class="lc-seccion" id="sec">${({ renta: secRenta, buscar: secBuscar, cifras: secCifras, radiografia: secRadiografia, comprobaciones: secComprobaciones, comparar: secComparar }[E.pestana])()}</section>` : '';
    const sigue = SW.hacia_simulacros ? `<div class="lc-sigue"><div class="lc-col" style="gap:4px;flex:1 1 360px"><span class="lc-h3" style="font-size:18px">¿Y este año?</span><p class="lc-nota">Mira cuánto pagarías si el año acabara hoy y qué pasaría si vendes.</p></div><a class="lc-btn borde" href="${SIMULACROS}">Probar SimulAcros</a></div>` : '';
    const otra = E.otro ? `<p class="lc-aviso" role="alert" id="aviso-otra"><b>Has subido un informe de ${esc(E.otro.plataforma)}.</b> ${esc(AVISO_OTRA)} <a href="${WEB}/empieza-aqui">Hablar con un asesor</a></p>` : '';
    const ejemplo = i.ejemplo ? '<p class="lc-aviso" id="aviso-ejemplo">Estás viendo un informe de ejemplo, con datos inventados. Sube el tuyo para ver tus cifras.</p>' : '';
    return `<div class="lc-res">${ejemplo}${cab}${avisos}<div class="lc-col" style="gap:8px">${informes}${otra}</div>${tabs}${sec}${sigue}<p class="lc-pie">Lectura automática de tu informe. No es asesoramiento fiscal: antes de presentar tu declaración, revísala con un asesor o llámanos al ${esc(TEL)}.</p></div>`;
  }

  // ---------- Para la renta ----------
  const CAT_CORTA = { 'Cripto -> Cripto': 'a otra cripto', 'Cripto -> FIAT': 'a euros', 'Cripto -> Bienes y servicios': 'comisiones y gastos', 'Cripto -> NFT': 'a NFT', 'Otras': 'otras' };
  const UMBRALES = [[0, 'Todas las monedas'], [1, 'Resultado de más de 1 €'], [5, 'De más de 5 €'], [10, 'De más de 10 €'], [50, 'De más de 50 €'], [100, 'De más de 100 €']];
  function secRenta() {
    const i = inf(), e = (v) => B.eur(v);
    const fr = B.filasRenta(i, { detalle: E.detalle, umbral: E.umbral }), n = B.negritas(i), porLinea = fr.detalle === 'moneda_contrapartida';
    const par = (adq, tr) => `<td class="solo-m"><span class="lc-par"><span>Adquisición <span class="num">${e(adq)}</span></span><span>Transmisión <span class="num">${e(tr)}</span></span></span></td>`;
    const tres = (o) => `<td class="d num no-m">${e(o.coste)}</td><td class="d num no-m">${e(o.valor_venta)}</td><td class="d num res ${cls(o.resultado)}"><b>${e(o.resultado)}</b></td>${par(o.coste, o.valor_venta)}`;
    // Arriba del todo, el total impreso; debajo, las monedas de 5 en 5 (E.verMonedas), ordenadas por resultado
    const total = fr.filas.length, ver = Math.min(E.verMonedas, total), queSon = porLinea ? 'filas' : 'monedas';
    const filas = fr.filas.slice(0, ver).map((f, k) => `<tr><td class="d num no-m">${k + 1}</td><td class="pri">${esc(f.activo)}${porLinea ? ` <span>${esc(CAT_CORTA[f.categoria] || f.categoria)}${f.clave ? ', clave ' + f.clave : ''}</span>` : ''}</td>${tres(f)}<td class="sec" data-e="Página del PDF">${pags(f.paginas)}</td></tr>`).join('');
    const ti = fr.total_impreso;
    // la suma de las filas solo se enseña si dice algo distinto del total impreso (hay monedas fuera, o no cuadra al céntimo)
    const sumaIgual = ti && !fr.resto.filas && ['coste', 'valor_venta', 'resultado'].every((k) => Math.round(ti[k] * 100) === Math.round(fr.incluido[k] * 100));
    const resumen = [
      ti ? `<td class="no-m"></td><td class="pri">Total del informe</td>${tres(ti)}<td class="sec" data-e="De dónde sale" style="font-weight:400">${pild('impreso')} pág. ${ti.pagina}</td>` : '',
      sumaIgual ? '' : `<td class="no-m"></td><td class="pri">Suma de las ${fr.incluido.filas} ${queSon} que se meten</td>${tres(fr.incluido)}<td class="no-m"></td>`,
      fr.resto.filas ? `<td class="no-m"></td><td class="pri">Se quedan fuera ${fr.resto.filas} <span>(${esc(fr.resto_filas.slice(0, 8).map((f) => f.activo).join(', '))}${fr.resto.filas > 8 ? '…' : ''})</span></td>${tres(fr.resto)}<td class="no-m"></td>` : '',
    ].filter(Boolean);
    const arriba = resumen.map((celdas, k) => `<tr class="${k === 0 ? 'total' : ''}${k === resumen.length - 1 ? ' corte' : ''}">${celdas}</tr>`).join('');
    const mas = total > 5 ? `<div class="lc-fila" style="gap:6px 18px">${ver < total ? `<button type="button" class="lc-btn borde peq" id="b-mas">Mostrar ${Math.min(5, total - ver)} más</button><button type="button" class="lc-enlace" id="b-todas">Mostrar todas</button>` : ''}${ver > 5 ? '<button type="button" class="lc-enlace" id="b-menos">Mostrar menos</button>' : ''}<span class="lc-nota" id="cuantas">Se ven ${ver} de ${total} ${queSon}</span></div>` : '';
    const tsv = [(porLinea ? 'Moneda\tContrapartida\tClave' : 'Moneda') + '\tValor de adquisición\tValor de transmisión\tResultado']
      .concat(fr.filas.map((f) => (porLinea ? [f.activo, CAT_CORTA[f.categoria] || f.categoria, f.clave] : [f.activo]).concat([e(f.coste), e(f.valor_venta), e(f.resultado)]).join('\t'))).join('\n');
    const DS = B.destinosRenta(i, CASILLAS), D = Object.fromEntries(DS.map((d) => [d.id, d]));
    const tag = (d) => (MODO === 'renta' && d && d.confirmada === false ? '<span class="lc-tag">por confirmar</span>' : '');
    const conNumero = (d) => /\d/.test(d.casillas || ''), aparte = (d) => d.id === 'gp_monedas' || d.id === 'gp_otros';
    const txtMonedas = D.gp_monedas && D.gp_monedas.casillas ? (D.gp_monedas.casillas === '1800 a 1814' ? 'Casillas 1800 a 1814' : (/^\d/.test(D.gp_monedas.casillas) ? 'Casillas ' : '') + D.gp_monedas.casillas) : 'Casillas 1800 a 1814';
    const txtFuturos = D.gp_otros && D.gp_otros.casillas ? (D.gp_otros.casillas === '1626, clave 4' ? 'Casilla 1626 con la clave 4; los importes van en la 1631' : (/^\d/.test(D.gp_otros.casillas) ? 'Casilla ' : '') + D.gp_otros.casillas) : 'Casilla 1626 con la clave 4; los importes van en la 1631';
    const partes = (d) => d.lineas.filter((l) => l.importe).map((l) => `${esc(String(l.etiqueta).replace(/^Suma de /, '').replace(/^Sum of /, '').replace(/:$/, ''))} ${e(l.importe)}`).join(', ');
    const casilla = (d) => (d && d.importe ? `<tr><td class="pri"><span class="casilla">${esc(d.casillas)}</span>${tag(d)}</td><td class="d num res ${cls(d.importe)}"><b>${e(d.importe)}</b></td><td class="ancha">${esc(d.nombre.replace(/ \(.*\)$/, ''))}<br><span style="font-size:13.5px">${partes(d)}</span></td></tr>` : '');
    const simples = DS.filter((d) => !aparte(d) && conNumero(d)).map(casilla).join('');
    const tf = n.total_futuros && (n.total_futuros.ganancias || n.total_futuros.perdidas) ? n.total_futuros : null;
    const sin = DS.filter((d) => !aparte(d) && !conNumero(d) && d.base !== 'ninguna' && d.importe);
    return `${enlaceGuia()}<div class="lc-bloque"><header><h2 class="lc-h2">Monedas virtuales</h2><small>${esc(txtMonedas)}${tag(D.gp_monedas)}</small></header>
        <div class="lc-fila lc-entre"><div class="lc-fila"><button type="button" class="lc-chip" data-detalle="moneda" aria-pressed="${!porLinea}">Una fila por moneda</button><button type="button" class="lc-chip" data-detalle="moneda_contrapartida" aria-pressed="${porLinea}">Por moneda y contrapartida</button></div>
          <div class="lc-fila"><div style="width:220px"><select id="umbral" aria-label="Qué monedas se incluyen">${UMBRALES.map(([v, t]) => `<option value="${v}" ${v === E.umbral ? 'selected' : ''}>${t}</option>`).join('')}${UMBRALES.some(([v]) => v === E.umbral) ? '' : `<option value="${E.umbral}" selected>De más de ${e(E.umbral)} €</option>`}</select></div>
          <div style="width:150px"><input type="text" id="umbral-libre" inputmode="decimal" placeholder="Otro mínimo, en €" aria-label="Otro mínimo, en euros" value="${UMBRALES.some(([v]) => v === E.umbral) ? '' : e(E.umbral)}"></div>
          <button type="button" class="lc-btn borde peq" data-copiar="tsv">Copiar para Excel</button></div></div>
        ${fr.filas.length || fr.resto.filas ? `<table class="lc-tabla adapta"><thead><tr><th class="d">N.º</th><th>Moneda</th><th class="d">Valor de adquisición</th><th class="d">Valor de transmisión</th><th class="d">Resultado</th><th>Página del PDF</th></tr></thead><tbody>${arriba}${filas}</tbody></table>${mas}` : '<p class="lc-nota">Este informe no tiene ninguna operación al contado.</p>'}
        <pre id="tsv" hidden>${esc(tsv)}</pre></div>
      ${tf ? `<div class="lc-bloque"><header><h2 class="lc-h2">Futuros y derivados</h2><small>${esc(txtFuturos)}${tag(D.gp_otros)}</small></header>
        <table class="lc-tabla adapta"><thead><tr><th>Concepto</th><th class="d">Valor de adquisición</th><th class="d">Valor de transmisión</th><th class="d">Resultado</th><th>De dónde sale</th></tr></thead><tbody><tr><td class="pri">Total de futuros <span>(la adquisición son las pérdidas; la transmisión, las ganancias)</span></td><td class="d num no-m">${e(tf.perdidas)}</td><td class="d num no-m">${e(tf.ganancias)}</td><td class="d num res ${cls(tf.resultado)}"><b>${e(tf.resultado)}</b></td>${par(tf.perdidas, tf.ganancias)}<td class="sec" data-e="De dónde sale">${pild('impreso')} pág. ${tf.pagina}</td></tr></tbody></table></div>` : ''}
      <div class="lc-bloque"><header><h2 class="lc-h2">Casillas de un solo importe</h2></header>
        ${simples ? `<table class="lc-tabla adapta"><thead><tr><th>Casilla</th><th class="d">Importe</th><th>Qué incluye</th></tr></thead><tbody>${simples}</tbody></table>` : '<p class="lc-nota">Este informe no tiene ingresos que declarar en estas casillas.</p>'}
        ${sin.length ? `<p class="lc-aviso">Sin casilla asignada todavía: ${sin.map((d) => `${partes(d)} (${esc(d.nombre.replace(/ \(.*\)$/, '').toLowerCase())})`).join('; ')}.</p>` : ''}</div>`;
  }

  // ---------- Buscar una cifra ----------
  const APARTADOS = [['operaciones', 'Operaciones al contado'], ['futuros', 'Futuros y derivados'], ['total', 'Resultado total'], ['ingresos', 'Ingresos (staking, airdrops…)'], ['no_imponibles', 'Ingresos no imponibles'], ['perdidas_robos', 'Monedas perdidas y robadas']];
  const MES = ['Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio', 'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre'];
  function camposDe(c, o) {
    const mes = ['mes', 'Mes', o.meses.map((m) => [m, MES[+m - 1]])];
    const signo = ['signo', 'Solo las que dan', [['ganancias', 'Ganancia'], ['perdidas', 'Pérdida']]];
    const top = ['top', 'Cuántos enseñar', [[3, 'Los 3 primeros'], [5, 'Los 5 primeros'], [10, 'Los 10 primeros']]];
    const orden = ['orden', 'Orden', [['mayor', 'De mayor a menor'], ['menor', 'De menor a mayor'], ['clave', 'Por nombre o fecha']]];
    const l = (a) => a.map((x) => [x, x]);
    if (c.apartado === 'operaciones') return [
      ['cifra', 'Qué cifra', [['resultado', 'Resultado'], ['valor_venta', 'Valor de venta'], ['coste', 'Coste de adquisición'], ['cantidad', 'Cantidad de monedas'], ['n', 'Número de operaciones']], true],
      ['activo', 'Moneda', l(o.activos_operaciones)],
      ['categoria', 'Contrapartida', o.categorias.map((x) => [x, x.replace('Cripto -> ', 'A ').replace('A FIAT', 'A euros').replace('A Cripto', 'A otra cripto').replace('A Bienes y servicios', 'Comisiones y gastos')])],
      ['grupo', 'Clase de salida', [['venta', 'Ventas y permutas'], ['comision', 'Comisiones'], ['gasto', 'Gastos'], ['futuros', 'Pérdidas de futuros pagadas en cripto'], ['otros', 'Otras']]],
      ['tipo', 'Tipo exacto', l(o.tipos_operaciones)], ['exchange', 'Origen del lote', l(o.exchanges_origen)], mes, signo,
      ['sin_coste', 'Coste', [['1', 'Solo sin fecha de adquisición']]],
      ['agrupar', 'Desglosar por', [['activo', 'Moneda'], ['categoria', 'Contrapartida'], ['tipo', 'Tipo'], ['mes', 'Mes'], ['trimestre', 'Trimestre'], ['exchange', 'Origen del lote'], ['contrapartida', 'Moneda recibida']]],
      orden, top];
    if (c.apartado === 'futuros') return [
      ['cifra', 'Qué cifra', [['resultado', 'Resultado'], ['n', 'Número de liquidaciones']], true],
      ['exchange', 'Exchange', l(o.exchanges_futuros)], ['activo', 'Moneda de liquidación', l(o.activos_futuros)], mes, signo,
      ['agrupar', 'Desglosar por', [['exchange', 'Exchange'], ['activo', 'Moneda de liquidación'], ['mes', 'Mes'], ['trimestre', 'Trimestre']]], orden, top];
    if (c.apartado === 'ingresos' || c.apartado === 'no_imponibles') return [
      ['cifra', 'Qué cifra', [['valor', 'Valor en euros'], ['cantidad', 'Cantidad de monedas'], ['n', 'Número de ingresos']], true],
      ['tipo', 'Tipo', l(c.apartado === 'ingresos' ? o.tipos_ingresos : o.tipos_no_imponibles)],
      ['activo', 'Moneda', l(o.activos_ingresos)], ['exchange', 'Exchange o wallet', l(o.exchanges_ingresos)], mes,
      ['agrupar', 'Desglosar por', [['tipo', 'Tipo'], ['activo', 'Moneda'], ['exchange', 'Exchange o wallet'], ['mes', 'Mes'], ['trimestre', 'Trimestre']]], orden, top];
    return [];
  }
  const selectHTML = (id, etiqueta, ops, val, obligatorio) => `<label class="lc-campo"><span>${etiqueta}</span><select id="c-${id}" data-campo="${id}">${(obligatorio ? '' : '<option value="">Todo</option>') + ops.map(([v, t]) => `<option value="${esc(v)}" ${String(val) === String(v) ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label>`;
  const EJEMPLOS = ['resultado por moneda', 'resultado de BTC convertido a euros', 'las 5 monedas que más he perdido', 'staking de ETH', 'cuántas comisiones he pagado', 'resultado por mes'];
  const TIT_GRUPO = { activo: 'Moneda', categoria: 'Contrapartida', tipo: 'Tipo', mes: 'Mes', trimestre: 'Trimestre', exchange: 'Exchange', contrapartida: 'Moneda recibida', dia: 'Día', grupo: 'Clase' };
  function secBuscar() {
    const i = inf(), o = B.opciones(i), c = E.consulta, campos = camposDe(c, o);
    const r = B.buscar(i, Object.assign({}, c, c.sin_coste ? { sin_coste: true } : {}));
    const PRINCIPALES = { operaciones: ['cifra', 'activo', 'categoria', 'agrupar'], futuros: ['cifra', 'exchange', 'agrupar'], ingresos: ['cifra', 'tipo', 'activo', 'agrupar'], no_imponibles: ['cifra', 'tipo', 'activo', 'agrupar'] }[c.apartado] || [];
    const enUso = (id) => (id === 'sin_coste' ? !!c.sin_coste : c[id] !== undefined && c[id] !== '');
    const resto = campos.filter(([id]) => !PRINCIPALES.includes(id));
    const verResto = E.masFiltros || resto.some(([id]) => enUso(id));      // lo que está puesto no se esconde nunca
    const visibles = campos.filter(([id]) => PRINCIPALES.includes(id) || verResto);
    let h = `<div class="lc-bloque"><header><h2 class="lc-h2">¿Qué cifra buscas?</h2></header>
      <form id="f-texto" class="lc-fila"><div style="flex:1 1 300px"><input type="text" id="texto" placeholder="Por ejemplo: resultado de BTC convertido a euros" value="${esc(E.texto)}" aria-label="Escribe la cifra que buscas"></div><button class="lc-btn" type="submit">Buscar</button></form>
      <div class="lc-fila">${EJEMPLOS.map((x) => `<button type="button" class="lc-chip suave" data-ej="${esc(x)}">${esc(x)}</button>`).join('')}</div>
      ${E.entendido ? `<p class="lc-nota">Hemos entendido: ${esc(E.entendido.entendido)}. ${esc(E.entendido.notas.join(' '))}</p>` : ''}
      <div class="lc-campos">${selectHTML('apartado', 'Dónde buscar', APARTADOS, c.apartado, true)}${visibles.map(([id, et, ops, ob]) => selectHTML(id, et, ops, id === 'sin_coste' ? (c.sin_coste ? '1' : '') : (c[id] === undefined ? '' : c[id]), ob)).join('')}</div>
      ${resto.length && !resto.some(([id]) => enUso(id)) ? `<div><button type="button" class="lc-enlace" id="b-filtros">${E.masFiltros ? 'Menos filtros' : 'Más filtros'}</button></div>` : ''}</div>`;
    h += `<div class="lc-bloque"><span class="lc-eti">${esc(r.descripcion)}</span>
      <div class="lc-fila" style="align-items:baseline;gap:16px"><span class="lc-grande ${color(r)}" id="cifra">${valor(r.valor, r.unidad)}</span>${pild(r.grupos ? r.valor_fuente : r.fuente)}</div>
      <p class="lc-nota">${esc(r.donde || '')}${r.n ? ` (${B.eur(r.n, 0)} filas detrás${r.paginas.length ? ', ' + pags(r.paginas) : ''})` : ''}</p>
      ${r.avisos.map((a) => `<p class="lc-aviso">${esc(a)}</p>`).join('')}`;
    if (r.grupos) {
      const max = Math.max(1e-9, ...r.grupos.map((g) => Math.abs(g.valor)));
      h += `<table class="lc-tabla adapta"><thead><tr><th>${esc(TIT_GRUPO[c.agrupar] || '')}</th><th class="d">${r.unidad === 'EUR' ? 'Euros' : 'Cifra'}</th><th style="width:32%"></th><th class="d">Filas</th><th>De dónde sale</th></tr></thead><tbody>` +
        r.grupos.map((g) => `<tr><td class="pri">${esc(g.clave || 'Sin dato')}</td><td class="d num res ${r.unidad === 'EUR' ? cls(g.valor) : ''}"><b>${valor(g.valor, r.unidad).replace(' €', '')}</b></td><td class="ancha"><div class="lc-barra ${g.valor < 0 ? 'neg' : 'pos'}" style="width:${Math.max(1, Math.round(Math.abs(g.valor) / max * 100))}%"></div></td><td class="d num sec" data-e="Filas">${g.n}</td><td class="sec" data-e="De dónde sale">${pild(g.fuente)} ${pags(g.paginas)}</td></tr>`).join('') +
        `</tbody></table>${r.total_grupos > r.grupos.length ? `<p class="lc-nota">Se enseñan ${r.grupos.length} de ${r.total_grupos}.</p>` : ''}`;
    }
    h += `<div class="lc-fila"><button type="button" class="lc-btn borde peq" id="b-filas">${E.verFilas ? 'Ocultar las filas' : 'Ver las filas que hay detrás'}</button></div>`;
    if (E.verFilas) h += tablaFilas(B.filas(i, r.consulta));
    return h + '</div>';
  }
  function tablaFilas(fs) {
    if (!fs.length) return '<p class="lc-nota">No hay filas detrás de esta cifra.</p>';
    const tope = 300, ver = fs.slice(0, tope), s = ver[0].seccion;
    let cab, fila;
    if (s === '1.1.1') {
      cab = ['Pág.', 'Fecha', 'Moneda', 'Cantidad', 'Adquirida', 'Origen', 'Recibe', 'Tipo', 'Coste', 'Venta', 'Resultado'];
      fila = (r) => [r.pagina, r.fecha, r.activo, r.cantidad, r.fecha_adq || 'sin fecha', (r.compra_entrada || []).join(', '), r.moneda_compra, r.tipo, B.eur(r.coste), B.eur(r.ingresos), `<span class="${cls(r.resultado)}">${B.eur(r.resultado)}</span>`];
    } else if (s === '1.3') {
      cab = ['Pág.', 'Fecha', 'Exchange', 'Moneda', 'Cantidad', 'Tipo', 'Resultado'];
      fila = (r) => [r.pagina, r.fecha, r.exchange_bloque, r.activo, r.cantidad, r.tipo, `<span class="${cls(r.resultado)}">${B.eur(r.resultado)}</span>`];
    } else {
      cab = ['Pág.', 'Fecha', 'Exchange', 'Tipo', 'Cantidad', 'Moneda', 'Nota', 'Valor'];
      fila = (r) => [r.pagina, r.fecha, r.intercambio, r.tipo, r.cantidad, r.divisa, r.nota, B.eur(r.valor)];
    }
    const num = new Set(['Cantidad', 'Coste', 'Venta', 'Resultado', 'Valor', 'Pág.']);
    return `<div class="lc-scroll"><table class="lc-tabla" style="font-size:13.5px"><thead><tr>${cab.map((x) => `<th class="${num.has(x) ? 'd' : ''}">${x}</th>`).join('')}</tr></thead><tbody>${ver.map((r) => `<tr>${fila(r).map((v, k) => `<td class="${num.has(cab[k]) ? 'd num' : ''}">${cab[k] === 'Resultado' ? v : esc(v)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>${fs.length > tope ? `<p class="lc-nota">Se enseñan las primeras ${tope} de ${B.eur(fs.length, 0)} filas.</p>` : ''}`;
  }
  function porTexto(t) {
    E.texto = t;
    if (!t.trim()) return;
    E.entendido = B.interpretar(t, inf());
    E.consulta = Object.assign({}, E.entendido.consulta);
    E.verFilas = false;
    pintar();
  }

  // ---------- Cifras clave ----------
  const calc = (id) => { try { return B.concepto(inf(), id); } catch (e) { return { id, nombre: id, valor: null, unidad: 'EUR', avisos: [e.message], paginas: [] }; } };
  function secCifras() {
    const i = inf(), o = B.opciones(i);
    const monedas = [...new Set([...o.activos_operaciones, ...o.activos_ingresos])];
    if (!monedas.includes(E.moneda)) E.moneda = monedas.includes('BTC') ? 'BTC' : monedas[0] || 'BTC';
    const grupos = {};
    for (const c of B.CATALOGO) if (!/^Control/.test(c.grupo)) (grupos[c.grupo] = grupos[c.grupo] || []).push(c);
    let izq = '';
    for (const [g, cs] of Object.entries(grupos)) {
      izq += `<div class="lc-grupo"><header><h3 class="lc-h3">${esc(g)}</h3>${g === 'Por moneda' ? `<div style="width:150px"><select id="moneda" aria-label="Moneda">${monedas.map((m) => `<option ${m === E.moneda ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select></div>` : ''}</header>`;
      for (const c of cs) {
        const id = c.params ? `${c.id}:${E.moneda}` : c.id, r = calc(id);
        const v = r.grupos ? `<span style="font-size:13px">lista de ${r.total_grupos}</span>` : `<span class="num ${color(r)}">${valor(r.valor, r.unidad)}</span>`;
        izq += `<label class="lc-marca"><input type="checkbox" id="m-${esc(id.replace(/[^a-zA-Z0-9]/g, '-'))}" data-id="${esc(id)}" ${E.perfil.includes(id) ? 'checked' : ''}><span>${esc(r.nombre)}</span>${v}</label>`;
      }
      izq += '</div>';
    }
    const sel = E.perfil.map(calc), cifras = sel.filter((r) => !r.grupos), listas = sel.filter((r) => r.grupos);
    const der = `<div class="lc-bloque sel"><header><h2 class="lc-h2">Tu selección</h2>${E.perfil.length ? '<button type="button" class="lc-enlace" id="b-vaciar">Quitar todas</button>' : ''}</header>
      ${cifras.length ? `<table class="lc-tabla"><tbody>${cifras.map((r) => `<tr><td class="pri">${esc(r.nombre)}<br><span style="font-size:13px">${pild(r.fuente)} ${pags(r.paginas)}</span></td><td class="d num ${color(r)}"><b>${valor(r.valor, r.unidad)}</b></td></tr>`).join('')}</tbody></table>` : (listas.length ? '' : '<p class="lc-nota">Marca en la lista las cifras que quieras tener a mano.</p>')}
      ${listas.map((r) => `<div class="lc-col" style="gap:4px"><h3 class="lc-h3">${esc(r.nombre)}</h3><table class="lc-tabla"><tbody>${r.grupos.slice(0, 12).map((g) => `<tr><td>${esc(g.clave)}</td><td class="d num ${cls(g.valor)}">${valor(g.valor, r.unidad)}</td></tr>`).join('')}</tbody></table></div>`).join('')}</div>`;
    return `<div class="lc-cifras"><div class="lc-bloque"><header><h2 class="lc-h2">Cifras de tu informe</h2></header><p class="lc-nota">Cada cifra, ya calculada sobre este informe. Marca las que quieras tener a mano.</p><div>${izq}</div></div>${der}</div>`;
  }

  // ---------- Radiografía ----------
  function secRadiografia() {
    const d = B.radiografia(inf()).filter((x) => !x.control);
    return `<div class="lc-bloque"><header><h2 class="lc-h2">Radiografía de tu informe</h2></header><p class="lc-nota">Lo que el informe cuenta sin que se lo preguntes.</p>
      <div class="lc-datos">${d.map((x) => `<div class="lc-dato"><b>${esc(x.titulo)}</b><span>${esc(x.texto)} ${pild(x.fuente)}</span></div>`).join('')}</div></div>`;
  }

  // ---------- Comprobaciones ----------
  function secComprobaciones() {
    const i = inf();
    const sec = {}; for (const r of i.filas) sec[r.seccion] = (sec[r.seccion] || 0) + 1;
    const comp = i.comprobaciones.map((c) => `<tr><td class="res"><span class="lc-estado ${c.ok ? 'ok' : 'ojo'}">${c.ok ? '✓ Cuadra' : 'Revisar'}</span></td><td class="pri">${esc(c.comprobacion)}</td><td class="sec" data-e="Detalle">${esc(c.detalle)}</td></tr>`).join('');
    const control = B.radiografia(i).filter((x) => x.control);
    const filas = L.CLAVES_RESUMEN.filter((k) => k in i.resumen).map((k) => `<tr><td class="pri" style="font-weight:400">${esc(i.resumen_etiquetas[k] || k)}</td><td class="d num res ${cls(i.resumen[k])}">${B.eur(i.resumen[k])}</td><td class="d num sec" data-e="Página">${i.resumen_pagina[k]}</td></tr>`).join('');
    return `<div class="lc-bloque"><header><h2 class="lc-h2">Qué hemos leído</h2></header><p class="lc-nota">Ejercicio ${i.ejercicio}${i.periodo ? `, del ${i.periodo[0]} al ${i.periodo[1]}` : ''}. Informe ${i.version === 'antigua' ? 'con la plantilla antigua' : i.idioma === 'en' ? 'en inglés' : 'en español'}, de ${i.paginas} páginas y ${B.eur(i.filas.length, 0)} filas.</p></div>
      <div class="lc-bloque"><header><h2 class="lc-h2">¿Cuadra el informe?</h2></header><table class="lc-tabla adapta"><thead><tr><th>Estado</th><th>Comprobación</th><th>Detalle</th></tr></thead><tbody>${comp}</tbody></table></div>
      ${control.length ? `<div class="lc-bloque"><header><h2 class="lc-h2">Para el asesor</h2></header><div class="lc-datos">${control.map((x) => `<div class="lc-dato"><b>${esc(x.titulo.replace(/^Control: /, ''))}</b><span>${esc(x.texto)} ${pild(x.fuente)}</span></div>`).join('')}</div></div>` : ''}
      <div class="lc-bloque"><header><h2 class="lc-h2">Las ${Object.keys(i.resumen).length} líneas del resumen</h2><small>Tal como están impresas</small></header><table class="lc-tabla adapta"><thead><tr><th>Línea del PDF</th><th class="d">Euros</th><th class="d">Página</th></tr></thead><tbody>${filas}</tbody></table></div>`;
  }

  // ---------- Comparar años ----------
  function secComparar() {
    if (E.informes.length < 2) return `<div class="lc-bloque"><header><h2 class="lc-h2">Comparar dos informes</h2></header><p class="lc-txt">Añade otro informe, por ejemplo el de otro ejercicio, y verás las diferencias concepto a concepto.</p><div><button type="button" class="lc-btn borde" data-accion="elegir">Añadir otro informe</button></div></div>`;
    const ops = E.informes.map((i, n) => [n, `${nombreCorto(i)} (${i.ejercicio})`]);
    const a = E.informes[E.cmpA], b = E.informes[E.cmpB], d = B.comparar(a, b);
    return `<div class="lc-bloque"><header><h2 class="lc-h2">Comparar dos informes</h2></header><div class="lc-campos">${selectHTML('cmpA', 'Primero', ops, E.cmpA, true)}${selectHTML('cmpB', 'Segundo', ops, E.cmpB, true)}</div>
      <table class="lc-tabla adapta"><thead><tr><th>Concepto</th><th class="d">${a.ejercicio}</th><th class="d">${b.ejercicio}</th><th class="d">Diferencia</th></tr></thead><tbody>${d.map((x) => `<tr><td class="pri">${esc(x.nombre)}</td><td class="d num sec" data-e="${a.ejercicio}">${valor(x.a, x.unidad)}</td><td class="d num sec" data-e="${b.ejercicio}">${valor(x.b, x.unidad)}</td><td class="d num res ${cls(x.diferencia)}"><b>${valor(x.diferencia, x.unidad)}</b></td></tr>`).join('')}</tbody></table></div>`;
  }

  // ---------- Pintar y eventos ----------
  function pintar() {
    const foco = document.activeElement && document.activeElement.id;
    pintarCabecera();
    const v = $('#vista');
    if (MODO === 'renta') {   // dentro del panel: solo «Para la renta» de este informe
      v.innerHTML = E.informes.length ? `<div class="lc-res"><section class="lc-seccion" id="sec">${secRenta()}</section></div>` : `<p class="lc-cargando" id="progreso" aria-live="polite">${esc(E.progreso || 'Leyendo el informe…')}</p>`;
      if (foco && document.getElementById(foco)) { try { document.getElementById(foco).focus({ preventScroll: true }); } catch (e) { /* sin foco */ } }
      return;
    }
    if (!SW.lector) v.innerHTML = '<div class="lc-col" style="max-width:640px;gap:16px"><h1 class="lc-h2">El lector está apagado</h1><p class="lc-txt">Con el interruptor apagado en el panel, esta página no existe para quien visita la web y desaparece la entrada desde SimulAcros.</p><div><button type="button" class="lc-btn borde" data-accion="hoja">Abrir los interruptores</button></div></div>';
    else v.innerHTML = E.informes.length ? vistaResultado() : vistaEntrada();
    const act = v.querySelector('.lc-tab[aria-current="page"]');
    if (act) { const nav = act.parentNode; if (act.offsetLeft < nav.scrollLeft || act.offsetLeft + act.offsetWidth > nav.scrollLeft + nav.clientWidth) nav.scrollLeft = Math.max(0, act.offsetLeft - 16); }
    if (foco && document.getElementById(foco)) { try { document.getElementById(foco).focus({ preventScroll: true }); } catch (e) { /* sin foco */ } }
    const pr = $('#progreso'); if (pr && E.progreso && !pr.textContent) pr.textContent = E.progreso;   // la entrada viene del servidor, sin el progreso
  }
  document.addEventListener('click', (ev) => {
    const t = ev.target.closest('[data-accion],[data-i],[data-p],[data-detalle],[data-ej],[data-copiar],#b-filas,#b-vaciar,#b-filtros,#b-mas,#b-todas,#b-menos'); if (!t) return;
    const d = t.dataset;
    if (d.accion === 'elegir') { if ($('#archivo')) $('#archivo').click(); }
    else if (d.accion === 'volver') volverAlPanel();
    else if (d.accion === 'ejemplo') {
      progreso('Cargando el informe de ejemplo…');
      cargarEjemplo().then(() => { E.informes = [window.EJEMPLO_CT]; E.activo = 0; E.progreso = ''; E.otro = null; E.verMonedas = 5; pintar(); window.scrollTo(0, 0); },
        () => progreso('No se ha podido cargar el informe de ejemplo. Vuelve a intentarlo.'));
    }
    else if (d.accion === 'reiniciar') { E.informes = []; E.activo = 0; E.progreso = ''; E.otro = null; E.verFilas = false; E.verMonedas = 5; pintar(); window.scrollTo(0, 0); }
    else if (d.i !== undefined) { E.activo = +d.i; E.verFilas = false; E.verMonedas = 5; pintar(); }
    else if (d.p) { E.pestana = d.p; try { location.hash = d.p; } catch (e) { /* sin hash */ } pintar(); }
    else if (d.detalle) { E.detalle = d.detalle; E.verMonedas = 5; pintar(); }
    else if (d.ej) porTexto(d.ej);
    else if (t.id === 'b-filas') { E.verFilas = !E.verFilas; pintar(); }
    else if (t.id === 'b-filtros') { E.masFiltros = !E.masFiltros; pintar(); }
    else if (t.id === 'b-mas') { E.verMonedas += 5; pintar(); }
    else if (t.id === 'b-todas') { E.verMonedas = 1e9; pintar(); }
    else if (t.id === 'b-menos') { E.verMonedas = 5; pintar(); }
    else if (t.id === 'b-vaciar') { E.perfil = []; guardar('perfil', E.perfil); pintar(); }
    else if (d.copiar) {
      const el = document.getElementById(d.copiar); if (!el) return;
      const hecho = () => { const x = t.textContent; t.textContent = 'Copiado'; setTimeout(() => { t.textContent = x; }, 1400); };
      const aMano = () => { el.hidden = false; const r = document.createRange(); r.selectNodeContents(el); const s = getSelection(); s.removeAllRanges(); s.addRange(r); t.textContent = 'Seleccionado: pulsa Ctrl+C'; };
      try { navigator.clipboard.writeText(el.textContent).then(hecho, aMano); } catch (e) { aMano(); }
    }
  });
  document.addEventListener('change', (ev) => {
    const t = ev.target;
    if (t.id === 'umbral') E.umbral = +t.value;
    else if (t.id === 'umbral-libre') E.umbral = Math.max(0, parseFloat(String(t.value).replace(/\./g, '').replace(',', '.')) || 0);
    else if (t.id === 'moneda') { const antes = E.moneda; E.moneda = t.value; E.perfil = E.perfil.map((id) => (id.startsWith('moneda.') && id.endsWith(':' + antes) ? id.replace(':' + antes, ':' + E.moneda) : id)); guardar('perfil', E.perfil); }
    else if (t.dataset.id) { const id = t.dataset.id; E.perfil = t.checked ? [...E.perfil, id] : E.perfil.filter((x) => x !== id); guardar('perfil', E.perfil); }
    else if (t.dataset.campo === 'cmpA' || t.dataset.campo === 'cmpB') E[t.dataset.campo] = +t.value;
    else if (t.dataset.campo) {
      const k = t.dataset.campo, v = t.value;
      if (k === 'apartado') E.consulta = { apartado: v };
      else if (v === '') delete E.consulta[k];
      else E.consulta[k] = k === 'top' ? +v : k === 'sin_coste' ? true : v;
      E.entendido = null; E.texto = '';
    } else return;
    pintar();
  });
  document.addEventListener('submit', (ev) => { if (ev.target.id === 'f-texto') { ev.preventDefault(); porTexto($('#texto').value); } });
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && MODO === 'renta' && !ev.target.closest('input, select, textarea')) volverAlPanel(); });
  const deHash = () => { const h = (location.hash || '').slice(1); if (SECCIONES.some(([k]) => k === h)) E.pestana = h; };
  window.addEventListener('hashchange', () => { if (MODO === 'renta') return; const antes = E.pestana; deHash(); if (E.pestana !== antes && E.informes.length) pintar(); });

  // ---------- Dentro del panel («Para la renta»): el panel manda el PDF que ha bajado con la sesión del asesor ----------
  // Solo se acepta de los paneles de Acros (C.paneles, lo pone el servidor) y de la ventana que contiene esta. El PDF se lee
  // aquí y no se guarda en ningún sitio; al cerrar, se va con la página.
  let PANEL = null;
  function volverAlPanel() { if (PANEL) window.parent.postMessage({ tipo: 'acros-lector-cerrar' }, PANEL); }
  if (MODO === 'renta') {
    const PANELES = Array.isArray(C.paneles) ? C.paneles : [];
    window.addEventListener('message', async (ev) => {
      if (ev.source !== window.parent || !PANELES.includes(ev.origin)) return;
      const m = ev.data || {};
      if (m.tipo !== 'acros-lector-renta' || !(m.pdf instanceof ArrayBuffer || ArrayBuffer.isView(m.pdf))) return;
      PANEL = ev.origin;
      if (m.tema === 'oscuro' || m.tema === 'claro') document.documentElement.dataset.tema = m.tema;   // como esté el panel
      C.renta = { cliente: String(m.cliente || '').slice(0, 120), archivo: String(m.archivo || '').slice(0, 180), volver: String(m.volver || 'Volver').slice(0, 80) };
      E.informes = []; E.progreso = 'Leyendo el informe…'; pintar();
      try {
        // solo en las pruebas de Acros (el servidor de pruebas pone «pruebas»): un «PDF» que empieza así es el informe inventado de Acros 11
        const cabeza = new Uint8Array(m.pdf instanceof ArrayBuffer ? m.pdf : m.pdf.buffer, 0, Math.min(18, m.pdf.byteLength));
        if (C.pruebas && String.fromCharCode.apply(null, cabeza) === '%PDF-ACROS-EJEMPLO') { await cargarEjemplo(); E.informes = [window.EJEMPLO_CT]; E.activo = 0; E.pestana = 'renta'; E.verMonedas = 5; pintar(); return; }
        await cargarPdfjs();
        const r = await L.leerInforme(m.pdf, { nombre: C.renta.archivo, progreso: (n, total) => { if (n % 12 === 0 || n === total) progreso(`Leyendo el informe: página ${n} de ${total}`); }, pausa: () => new Promise((ok) => setTimeout(ok)) });
        if (!r.es_informe_cointracking) { E.progreso = 'Este PDF no es un informe fiscal de CoinTracking: no hay casillas que sacar.'; pintar(); return; }
        E.informes = [r]; E.activo = 0; E.pestana = 'renta'; E.verMonedas = 5; pintar();
      } catch (e) { E.progreso = 'No se ha podido leer el informe. Ciérralo y vuelve a abrirlo.'; pintar(); }
    });
    pintar();
    window.parent.postMessage({ tipo: 'acros-lector-listo' }, '*');   // solo avisa de que está lista; no lleva nada
  } else {
    deHash();
    if (!ENTRADA) pintar();   // con la entrada del servidor no hay nada que pintar hasta que se sube un informe
  }
})();
