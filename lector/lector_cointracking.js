/*
 * lector_cointracking.js — Lector del informe fiscal PDF de CoinTracking (Acros 11)
 *
 * Lee el PDF «Informe fiscal / Tax report» de CoinTracking (plantilla española, inglesa
 * o la antigua), lo convierte en datos y comprueba que todo cuadra
 * (filas -> subtotales -> totales -> resumen).
 *
 * Sin programas externos: solo necesita pdf.js (pdfjs-dist 3.x).
 *   Node:       const { leerInforme } = require('./lector_cointracking.js');
 *               const informe = await leerInforme(fs.readFileSync('informe.pdf'));
 *   Navegador:  const informe = await LectorCT.leerInforme(arrayBuffer);   // con pdfjsLib cargado
 *
 * Los importes en euros salen como números con 2 decimales; las sumas se hacen en céntimos.
 *
 * Cambios
 *   1.1 (30/11/2026)  «Moneda de compra» (apartado 1.1.1) se sitúa por su borde derecho: es la única columna de
 *                     texto alineada a la derecha. Antes se situaba por donde empieza el rótulo de la cabecera, y en
 *                     los informes en inglés («Buy coin») una moneda de 8 caracteres o más se leía pegada al origen
 *                     del lote, dejando la moneda de compra vacía. Dos comprobaciones nuevas: filas del 1.1.1
 *                     completas, y resultado = valor de venta − coste fila a fila.
 *   1.0 (29/11/2026)  Primera versión.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.LectorCT = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const VERSION = '1.2';   // 1.2: si el PDF no es de CoinTracking, devuelve el texto de sus dos primeras páginas (texto_inicio)
  const RE_FECHA = /^\d\d\.\d\d\.\d{4}$/;
  const RE_NUM = /^-?[\d.]*\d,\d+$/;
  const RE_EUR2 = /^-?[\d.]*\d,\d\d$/;
  const RE_IMPORTES = /-?[\d.]*\d,\d\d(?!\d)/g;

  // Las 39 líneas del resumen, en el orden fijo en que aparecen.
  const CLAVES_RESUMEN = [
    'contado.precio_venta', 'contado.coste', 'contado.gp',
    'regalos.precio_venta', 'regalos.coste', 'regalos.gp',
    'nft.precio_venta', 'nft.coste', 'nft.gp',
    'derivados.ganancias', 'derivados.perdidas', 'derivados.gp',
    'caja.contado_gp', 'caja.regalos_gp', 'caja.nft_gp', 'caja.derivados_gp', 'caja.total_gp',
    'ingresos.airdrops', 'ingresos.mineria', 'ingresos.prestamos', 'ingresos.dividendos',
    'ingresos.otros', 'ingresos.intereses', 'ingresos.ingresos', 'ingresos.recompensas_bonus',
    'ingresos.masternodes', 'ingresos.recompensas_liquidez', 'ingresos.staking', 'ingresos.total',
    'caja.ingresos_total',
    'no_imponibles.airdrops', 'no_imponibles.ingresos', 'no_imponibles.total',
    'otros.regalos_recibidos', 'otros.donaciones', 'otros.monedas_perdidas',
    'otros.monedas_robadas', 'otros.mineria_comercial', 'otros.acunado',
  ];

  const CATEGORIAS = {
    'Cripto -> Cripto': 'Cripto -> Cripto', 'Crypto -> Crypto': 'Cripto -> Cripto',
    'Cripto -> FIAT': 'Cripto -> FIAT', 'Crypto -> FIAT': 'Cripto -> FIAT',
    'Cripto -> Bienes y servicios': 'Cripto -> Bienes y servicios', 'Crypto -> goods': 'Cripto -> Bienes y servicios',
    'Crypto -> Goods and services': 'Cripto -> Bienes y servicios',
    'Cripto -> NFT': 'Cripto -> NFT', 'Crypto -> NFT': 'Cripto -> NFT',
    'Otras': 'Otras', 'Others': 'Otras',
  };

  // Tipos de operación: inglés -> español (el nombre en español es el canónico).
  const TIPOS_EN = {
    'Trade': 'Operación', 'Spend': 'Gasto', 'Trade fee': 'Comisión por operación', 'Trade Fee': 'Comisión por operación',
    'Withdrawal Fee': 'Comisión por retirada', 'Deposit Fee': 'Comisión por depósito', 'Other Fee': 'Otras comisiones',
    'Other Expense': 'Otros gastos', 'Settlement Fee': 'Comisión de liquidación', 'Margin Fee': 'Comisión por Apalancamiento',
    'Borrowing Fee': 'Comisión de empréstito', 'Provide Liquidity': 'Proporcionar liquidez',
    'Derivatives / Futures Loss': 'Pérdidas por Derivados / Futuros', 'Derivatives / Futures Profit': 'Beneficio de Derivados / Futuros',
    'Income': 'Ingresos', 'Interest Income': 'Ingresos por intereses', 'Other Income': 'Otro ingreso',
    'Reward / Bonus': 'Recompensa / Bonificación', 'LP Rewards': 'Recompensas de LP', 'Lending Income': 'Ingresos por préstamos',
    'Income (non taxable)': 'Ingreso (no imponible)', 'Other Income (non taxable)': 'Otro ingreso (no imponible)',
    'Airdrop (non taxable)': 'Airdrop (no imponible)', 'Lost': 'Perdido', 'Stolen': 'Robado',
    'Short': 'A corto plazo', 'Long': 'A largo plazo',
  };

  // Grupo de cada tipo, para poder pedir «comisiones», «ventas», etc.
  function grupoDeTipo(tipo) {
    if (/^Comisi|comisiones$/i.test(tipo)) return 'comision';
    if (tipo === 'Operación') return 'venta';
    if (tipo === 'Gasto' || tipo === 'Otros gastos') return 'gasto';
    if (/Derivados/.test(tipo)) return 'futuros';
    return 'otros';
  }

  // Tipo del apartado 2 -> línea del resumen
  const TIPO_A_RESUMEN = {
    'Airdrop': 'ingresos.airdrops', 'Ingresos': 'ingresos.ingresos', 'Ingresos por intereses': 'ingresos.intereses',
    'Otro ingreso': 'ingresos.otros', 'Recompensa / Bonificación': 'ingresos.recompensas_bonus',
    'Recompensas de LP': 'ingresos.recompensas_liquidez', 'Staking': 'ingresos.staking',
    'Minería': 'ingresos.mineria', 'Ingresos por préstamos': 'ingresos.prestamos',
    'Dividendos': 'ingresos.dividendos', 'Masternode': 'ingresos.masternodes',
  };

  const num = (s) => parseFloat(s.replace(/\./g, '').replace(',', '.'));
  const cent = (x) => Math.round(x * 100);
  const sumaEur = (arr) => arr.reduce((a, x) => a + cent(x), 0) / 100;
  const importes = (t) => (t.match(RE_IMPORTES) || []).map(num);
  const fechaIso = (f) => (f && RE_FECHA.test(f) ? `${f.slice(6, 10)}-${f.slice(3, 5)}-${f.slice(0, 2)}` : '');

  function claseFuente(nombre) {
    const mono = /mono/i.test(nombre);
    const negrita = /B$|Bold|BI$/.test(nombre);
    return (mono ? 'M' : 'S') + (negrita ? 'B' : '');
  }

  async function celdasDePagina(pagina, fuentes) {
    const vp = pagina.getViewport({ scale: 1 });
    const tc = await pagina.getTextContent();
    const celdas = [];
    for (const it of tc.items) {
      if (!it.str || !it.str.trim()) continue;
      if (!fuentes.has(it.fontName)) {
        if (!pagina.commonObjs.has(it.fontName)) await pagina.getOperatorList();
        let nombre = '';
        try { nombre = pagina.commonObjs.get(it.fontName).name || ''; } catch (e) { nombre = ''; }
        fuentes.set(it.fontName, claseFuente(nombre));
      }
      const x = it.transform[4];
      celdas.push({ x, r: x + it.width, y: vp.height - it.transform[5], t: it.str.trim(), f: fuentes.get(it.fontName), z: Math.round(Math.abs(it.transform[0]) * 10) / 10 });
    }
    // agrupar en líneas por altura
    celdas.sort((a, b) => a.y - b.y || a.x - b.x);
    const lineas = [];
    for (const c of celdas) {
      const ult = lineas[lineas.length - 1];
      if (ult && Math.abs(ult.y - c.y) < 0.3) ult.celdas.push(c);
      else lineas.push({ y: c.y, celdas: [c] });
    }
    for (const l of lineas) {
      l.celdas.sort((a, b) => a.x - b.x);
      l.texto = l.celdas.map((c) => c.t).join(' ');
      l.f = l.celdas[0].f;
      l.z = l.celdas[0].z;
    }
    return { ancho: vp.width, alto: vp.height, lineas };
  }

  function tipoDeCabecera(etqs) {
    const t = etqs.join(' | ');
    if (/Compra\/Entrada|Buy\/Input/.test(t)) return 'A';
    if (/Corto\/Largo|Short\/Long/.test(t)) return 'B';
    if (/Fecha del depósito|Date of deposit/.test(t)) return 'C';
    if (/Fecha de pago|Date of payout|Date of payment/.test(t)) return 'D';
    if (/Fecha de la pérdida|Date of loss/.test(t)) return 'E';
    return null;
  }

  const unir = (cs) => cs.slice().sort((a, b) => a.l - b.l || a.x - b.x).map((c) => c.t).join(' ');
  const tipoCanon = (t) => TIPOS_EN[t] || t;

  // Convierte una fila (celdas con posición) en campos con nombre.
  function campos(fila) {
    const { tt, cols, bordes } = fila;
    const todas = fila.celdas;                 // {x, r, t, l} con l = nº de línea dentro de la fila
    const principal = todas.filter((c) => c.l === 0);
    const r = { seccion: fila.seccion, pagina: fila.pagina };
    Object.assign(r, fila.bloque || {});
    const entre = (a, b) => todas.filter((c) => c.x >= a - 1 && c.x < b - 1);
    if (tt === 'A') {
      const [, dacq, dsold, exch, coin, cat, tipo] = cols;
      r.cantidad = principal.filter((c) => c.x < dacq - 1).map((c) => c.t).join(' ');
      r.fecha_adq = unir(entre(dacq, dsold));
      r.fecha = unir(entre(dsold, exch));
      // «Moneda de compra» es la única columna de texto alineada a la DERECHA: sus celdas terminan en el borde
      // derecho de la cabecera y empiezan tanto más a la izquierda cuanto más largo es el nombre. No vale situarla
      // por donde empieza el rótulo: «Buy coin» es corto y una moneda de 8 caracteres empieza antes que él.
      // El origen del lote, en cambio, empieza siempre en su borde izquierdo y se parte en líneas cortas, así que
      // nunca termina en el borde de la moneda.
      const rMon = fila.colsR ? fila.colsR[4] : NaN;
      const esMoneda = (x) => x.x >= coin - 1 || (x.x > exch + 1 && Math.abs(x.r - rMon) < 1.5);
      const zona = entre(exch, cat);
      r.compra_entrada = unir(zona.filter((x) => !esMoneda(x))).split(',').map((s) => s.trim()).filter(Boolean);
      r.moneda_compra = unir(zona.filter(esMoneda));
      const c = unir(entre(cat, tipo));
      r.categoria = CATEGORIAS[c] || c;
      r.tipo = tipoCanon(unir(todas.filter((x) => x.x >= tipo - 1 && !RE_NUM.test(x.t))));
      r.grupo = grupoDeTipo(r.tipo);
      const imp = principal.filter((x) => x.x >= tipo - 1 && RE_NUM.test(x.t)).map((x) => num(x.t));
      r.coste = imp[0] || 0; r.ingresos = imp[1] || 0; r.resultado = imp[2] || 0;
      if (imp.length !== 3) r.importes_leidos = imp.length;      // lo normal son tres; si no, lo dicen las comprobaciones
    } else if (tt === 'B') {
      const [, dacq, dsold, term, tipo] = cols;
      r.cantidad = principal.filter((c) => c.x < dacq - 1).map((c) => c.t).join(' ');
      r.fecha_adq = unir(entre(dacq, dsold));
      r.fecha = principal.filter((c) => c.x >= dsold - 1 && c.x < dsold + 45 && RE_FECHA.test(c.t)).map((c) => c.t).join(' ');
      r.dias = principal.filter((c) => c.x >= dsold + 45 && c.x < term - 1).map((c) => c.t).join(' ');
      r.plazo = tipoCanon(unir(entre(term, tipo)));
      r.tipo = tipoCanon(unir(todas.filter((x) => x.x >= tipo - 1 && !RE_NUM.test(x.t))));
      r.grupo = 'futuros';
      const imp = {};
      for (const x of principal) {
        if (x.x >= tipo - 1 && RE_NUM.test(x.t)) {
          let mejor = 0;
          bordes.forEach((b, i) => { if (Math.abs(b - x.r) < Math.abs(bordes[mejor] - x.r)) mejor = i; });
          imp[bordes.length - 1 - mejor] = num(x.t);   // 0 = última columna (resultado)
        }
      }
      r.resultado = imp[0] || 0; r.ingresos = imp[1] || 0; r.coste = imp[2] || 0;
      r.coste_inicial = imp[3] === undefined ? null : imp[3];
    } else {
      const [exch, tipo, fecha, , coin, nota] = cols;
      const nvals = tt === 'C' ? 1 : 2;
      const vals = principal.filter((x) => x.x > nota + 60 && RE_EUR2.test(x.t) && bordes.some((b) => Math.abs(b - x.r) < 2)).slice(-nvals);
      const vx = vals.length ? Math.min(...vals.map((v) => v.x)) : 1e9;
      r.intercambio = unir(entre(exch, tipo));
      r.tipo = tipoCanon(unir(entre(tipo, fecha)));
      r.fecha = (principal.find((c) => RE_FECHA.test(c.t) && c.x >= fecha - 2 && c.x < fecha + 45) || {}).t || '';
      r.cantidad = principal.filter((c) => c.x >= fecha + 45 && c.x < coin - 1 && RE_NUM.test(c.t)).map((c) => c.t).join(' ');
      r.divisa = unir(entre(coin, nota));
      r.nota = unir(todas.filter((c) => c.x >= nota - 1 && c.x < vx - 1));
      if (tt === 'C') r.valor = vals.length ? num(vals[vals.length - 1].t) : 0;
      else { r.coste = vals.length > 0 ? num(vals[0].t) : 0; r.valor = vals.length > 1 ? num(vals[1].t) : 0; }
    }
    r.fecha_iso = fechaIso(r.fecha);
    r.cantidad_num = r.cantidad ? num(r.cantidad) : 0;
    return r;
  }

  /**
   * Lee un informe fiscal de CoinTracking.
   * @param {ArrayBuffer|Uint8Array|Buffer} datos  El PDF.
   * @param {object} [op]  { pdfjsLib, nombre, progreso(pagina, total), pausa() }
   */
  async function leerInforme(datos, op) {
    op = op || {};
    let pdfjs = op.pdfjsLib || (typeof pdfjsLib !== 'undefined' ? pdfjsLib : null);   // eslint-disable-line no-undef
    if (!pdfjs && typeof require === 'function') {
      const w = console.warn, l = console.log;                  // pdf.js avisa de que no hay «canvas»; no hace falta
      console.warn = () => {}; console.log = () => {};
      try { pdfjs = require('pdfjs-dist/legacy/build/pdf.js'); } finally { console.warn = w; console.log = l; }
    }
    if (!pdfjs) throw new Error('Falta pdf.js (pdfjs-dist)');
    const bytes = datos instanceof Uint8Array ? new Uint8Array(datos) : new Uint8Array(datos);
    const doc = await pdfjs.getDocument({ data: bytes, disableFontFace: true, verbosity: 0, isEvalSupported: false }).promise;

    const inf = {
      lector: VERSION, archivo: op.nombre || null, paginas: doc.numPages, idioma: null, version: null, ejercicio: null, periodo: null,
      es_informe_cointracking: false,
      resumen: {}, resumen_pagina: {}, resumen_etiquetas: {},
      filas: [], subtotales: [], totales_categoria: {}, totales_seccion: {}, totales_43: {},
      secciones: {}, avisos: [], comprobaciones: [],
    };
    const fuentes = new Map();

    // --- Portada -----------------------------------------------------------------
    const p1 = await celdasDePagina(await doc.getPage(1), fuentes);
    const portada = p1.lineas.map((l) => l.texto).join(' ');
    let m = portada.match(/(?:Informe fiscal para el ejercicio|Tax report for) (\d{4})/);
    if (!m) {
      inf.avisos.push('No parece un informe fiscal de CoinTracking: la portada no lleva el título esperado.');
      // El texto de las dos primeras páginas, para que la página pueda reconocer de qué plataforma es (el informe fiscal
      // de un exchange, por ejemplo) con las huellas que da el panel. No sale del navegador.
      let texto = portada;
      if (doc.numPages > 1) {
        try { texto += ' ' + (await celdasDePagina(await doc.getPage(2), fuentes)).lineas.map((l) => l.texto).join(' '); } catch (e) { /* sin segunda página legible */ }
      }
      inf.texto_inicio = texto;
      await doc.destroy();
      return inf;
    }
    inf.es_informe_cointracking = true;
    inf.ejercicio = parseInt(m[1], 10);
    inf.idioma = /Tax report for/.test(portada) ? 'en' : 'es';
    inf.version = inf.idioma === 'es' && /Dear CoinTracking/.test(portada) ? 'antigua' : '2026';
    m = portada.match(/(\d\d\.\d\d\.\d{4}) (?:y el|to|and) (\d\d\.\d\d\.\d{4})/);
    inf.periodo = m ? [m[1], m[2]] : null;

    // --- Resumen y detalle --------------------------------------------------------
    const valoresResumen = [];
    let enResumen = true;
    let seccion = null, tt = null, cols = null, colsR = null, yCab = 0, bordesCab = [], bloque = null, actual = null;
    const crudas = [];

    for (let n = 2; n <= doc.numPages; n++) {
      if (op.progreso) op.progreso(n, doc.numPages);
      if (op.pausa && n % 12 === 0) await op.pausa();                          // deja respirar a la página del navegador
      const pagina = await doc.getPage(n);
      const pg = await celdasDePagina(pagina, fuentes);
      pagina.cleanup();
      const horizontal = pg.ancho > pg.alto;
      if (!horizontal) {
        if (enResumen) {
          for (const l of pg.lineas) {
            const ult = l.celdas[l.celdas.length - 1];
            const mm = ult.t.match(/^(-?[\d.]*\d,\d\d) EUR$/);
            if (mm && l.celdas.length >= 2) valoresResumen.push({ etiqueta: l.celdas.slice(0, -1).map((c) => c.t).join(' '), valor: num(mm[1]), pagina: n });
          }
        }
        continue;
      }
      enResumen = false;
      for (const l of pg.lineas) {
        const { f, z, texto } = l;
        if (l.y > 540 && f[0] === 'S' && z <= 7) continue;                      // pie de página
        if (f === 'SB' && z >= 11.5) continue;                                 // título de nivel 1
        if (f === 'SB' && z >= 9.5) {                                          // título de apartado
          const ms = texto.match(/^(\d(?:\.\d)*)\.?\s/);
          if (ms) { seccion = ms[1]; bloque = null; actual = null; tt = null; inf.secciones[seccion] = inf.secciones[seccion] || { pagina: n, titulo: texto }; }
          continue;
        }
        if (f === 'SB') {                                                      // cabeceras y títulos de bloque (6,5 pt)
          let mb = texto.match(/^(?:Categoría de transacción|Transaction category): (.*?) \| (?:Activo|Asset): (.*)$/);
          if (mb) { bloque = { bloque_categoria: CATEGORIAS[mb[1]] || mb[1], activo: mb[2] }; actual = null; continue; }
          mb = texto.match(/^(?:Intercambio|Exchange): (.*?) \| (?:Activo|Asset): (.*)$/);
          if (mb) { bloque = { exchange_bloque: mb[1], activo: mb[2] }; actual = null; continue; }
          const etqs = l.celdas.map((c) => c.t);
          const nuevo = /^(Cantidad|Amount|Intercambio|Exchange)$/.test(etqs[0]) ? tipoDeCabecera(etqs) : null;
          if (nuevo) {
            tt = nuevo; cols = l.celdas.map((c) => c.x); colsR = l.celdas.map((c) => c.r); yCab = l.y; actual = null;
            const esperadas = { A: 7, B: 5, C: 6, D: 6, E: 6 }[tt];
            if (cols.length !== esperadas && !inf.avisos.some((a) => /cabecera/.test(a))) inf.avisos.push(`Una cabecera de tabla (apartado ${seccion}, página ${n}) tiene ${cols.length} columnas en vez de ${esperadas}: revisar el lector.`);
            bordesCab = bordesCab.filter((b) => Math.abs(b.y - yCab) < 9);
          }
          for (const c of l.celdas) if (c.x > 520) bordesCab.push({ y: l.y, r: c.r });
          continue;
        }
        if (f === 'MB') {                                                      // «Suma:» en negrita
          const imp = importes(texto);
          if (/^Total sum of cryptocurrencies/.test(texto)) inf.totales_43[/stolen/.test(texto) ? 'robadas' : 'perdidas'] = { importes: imp, pagina: n };
          else inf.subtotales.push({ seccion, pagina: n, bloque: Object.assign({}, bloque || {}), importes: imp });
          actual = null;
          continue;
        }
        if (f === 'S') {                                                       // totales en letra normal
          const imp = importes(texto);
          if (/^Sum::/.test(texto)) inf.totales_seccion[seccion] = { importes: imp, pagina: n };
          else {
            const mc = texto.match(/^(.*?):\s/);
            if (mc && imp.length === 3) inf.totales_categoria[CATEGORIAS[mc[1]] || mc[1]] = { coste: imp[0], ingresos: imp[1], resultado: imp[2], pagina: n };
          }
          actual = null;
          continue;
        }
        if (f === 'M' && tt && cols) {                                         // filas de datos
          const xFecha = tt === 'A' || tt === 'B' ? cols[2] : cols[2];
          const esNueva = l.celdas.some((c) => RE_FECHA.test(c.t) && c.x >= xFecha - 2 && c.x <= xFecha + 45);
          if (esNueva) {
            const bordes = [];
            for (const b of bordesCab.filter((x) => Math.abs(x.y - yCab) < 9).map((x) => x.r).sort((a, b) => a - b)) {
              if (!bordes.length || b - bordes[bordes.length - 1] > 2) bordes.push(b);
            }
            actual = { seccion, pagina: n, tt, cols, colsR, bordes, bloque: Object.assign({}, bloque || {}), celdas: l.celdas.map((c) => ({ x: c.x, r: c.r, t: c.t, l: 0 })), nl: 0 };
            crudas.push(actual);
          } else if (actual) {
            actual.nl += 1;
            for (const c of l.celdas) actual.celdas.push({ x: c.x, r: c.r, t: c.t, l: actual.nl });
          }
        }
      }
    }
    await doc.destroy();

    if (valoresResumen.length === CLAVES_RESUMEN.length) {
      CLAVES_RESUMEN.forEach((k, i) => {
        inf.resumen[k] = valoresResumen[i].valor;
        inf.resumen_pagina[k] = valoresResumen[i].pagina;
        inf.resumen_etiquetas[k] = valoresResumen[i].etiqueta;
      });
    } else {
      inf.avisos.push(`El resumen tiene ${valoresResumen.length} líneas en vez de 39: la plantilla ha cambiado y hay que revisar el lector.`);
    }
    inf.filas = crudas.map(campos);
    inf.solo_resumen = inf.filas.length === 0 && Object.keys(inf.secciones).length === 0;
    inf.comprobaciones = comprobar(inf);
    for (const c of inf.comprobaciones) if (!c.ok) inf.avisos.push(`${c.comprobacion}: ${c.detalle}`);
    return inf;
  }

  // --- Comprobaciones de cuadre ----------------------------------------------------
  const fmt = (x) => {
    const s = Math.abs(x).toFixed(2).split('.');
    return (x < 0 ? '-' : '') + s[0].replace(/\B(?=(\d{3})+(?!\d))/g, '.') + ',' + s[1];
  };

  function comprobar(inf) {
    const res = [];
    const R = inf.resumen;
    const hayR = Object.keys(R).length > 0;
    const tol = (n) => 0.011 + 0.005 * n;
    const ok = (nombre, a, b, t) => {
      const dif = Math.abs(a - b);
      res.push({ comprobacion: nombre, ok: dif <= t + 1e-9, detalle: `${fmt(a)} frente a ${fmt(b)} (diferencia ${fmt(dif)})` });
    };
    // 1) filas -> «Suma:» de su bloque
    const clave = (s, b) => `${s}|${b.bloque_categoria || b.exchange_bloque || ''}|${b.activo || ''}`;
    const grupos = new Map();
    for (const r of inf.filas) {
      if (r.seccion !== '1.1.1' && r.seccion !== '1.3') continue;
      const k = clave(r.seccion, r);
      if (!grupos.has(k)) grupos.set(k, []);
      grupos.get(k).push(r);
    }
    let malos = 0, vistos = 0;
    for (const st of inf.subtotales) {
      const g = grupos.get(clave(st.seccion, st.bloque));
      if (!g || st.importes.length !== 3) continue;
      vistos += 1;
      const s = [sumaEur(g.map((r) => r.coste)), sumaEur(g.map((r) => r.ingresos)), sumaEur(g.map((r) => r.resultado))];
      if (s.some((x, i) => Math.abs(x - st.importes[i]) > tol(g.length))) malos += 1;
    }
    if (grupos.size) {
      res.push({ comprobacion: 'Filas -> «Suma:» de cada bloque (1.1.1 y 1.3)', ok: malos === 0 && vistos === grupos.size,
        detalle: `${grupos.size} bloques, ${vistos} con su «Suma:», ${malos} sin cuadrar` });
    }
    // 2) subtotales -> totales por categoría
    const porCat = {};
    let nb = 0;
    for (const st of inf.subtotales) {
      if (st.seccion !== '1.1.1' || st.importes.length !== 3) continue;
      nb += 1;
      const c = st.bloque.bloque_categoria;
      porCat[c] = porCat[c] || [0, 0, 0];
      st.importes.forEach((v, i) => { porCat[c][i] += cent(v); });
    }
    const cats = Object.keys(inf.totales_categoria);
    for (const c of cats) {
      const v = inf.totales_categoria[c];
      ok(`«Suma:» de los bloques -> total de ${c}`, ((porCat[c] || [0, 0, 0])[2]) / 100, v.resultado, 0.02 * Math.max(1, nb) + 0.05);
    }
    // 3) categorías -> resumen 1.1.1
    if (hayR && cats.length) {
      const tc = cats.map((c) => inf.totales_categoria[c]);
      ok('Categorías -> resumen 1.1.1, precio de venta', sumaEur(tc.map((v) => v.ingresos)), R['contado.precio_venta'], 0.05);
      ok('Categorías -> resumen 1.1.1, costes', sumaEur(tc.map((v) => v.coste)), R['contado.coste'], 0.05);
      ok('Categorías -> resumen 1.1.1, resultado', sumaEur(tc.map((v) => v.resultado)), R['contado.gp'], 0.05);
    }
    // 4) 1.3 -> resumen
    const t13 = inf.totales_seccion['1.3'];
    if (hayR && t13 && t13.importes.length === 3) {
      ok('1.3 -> resumen, ganancias de derivados', t13.importes[1], R['derivados.ganancias'], 0.02);
      ok('1.3 -> resumen, pérdidas de derivados', -t13.importes[0], R['derivados.perdidas'], 0.02);
    }
    // 5) recuadros
    if (hayR) {
      ok('Recuadro 1: total = contado + regalos + NFT + derivados',
        sumaEur([R['caja.contado_gp'], R['caja.regalos_gp'], R['caja.nft_gp'], R['caja.derivados_gp']]), R['caja.total_gp'], 0.02);
      ok('Recuadro 1 = líneas de arriba (contado)', R['caja.contado_gp'], R['contado.gp'], 0.001);
      ok('Recuadro 2 = suma de ingresos generales', R['caja.ingresos_total'], R['ingresos.total'], 0.001);
    }
    // 6) apartados 2 y 3
    for (const [sec, k] of [['2', 'ingresos.total'], ['3', 'no_imponibles.total']]) {
      const fs = inf.filas.filter((r) => r.seccion === sec);
      if (hayR && fs.length) ok(`Apartado ${sec}: suma de filas -> resumen`, sumaEur(fs.map((r) => r.valor)), R[k], tol(fs.length));
    }
    const otros = inf.filas.filter((r) => r.seccion === '3' && /^Otro ingreso/.test(r.tipo));
    if (otros.length) {
      res.push({ comprobacion: 'Apartado 3: «Otro ingreso (no imponible)» no entra en el resumen', ok: false,
        detalle: `${otros.length} filas por ${fmt(sumaEur(otros.map((r) => r.valor)))} EUR que CoinTracking no suma en el resumen` });
    }
    // 7) fechas dentro del ejercicio
    const fuera = inf.filas.filter((r) => r.fecha_iso && r.fecha_iso.slice(0, 4) !== String(inf.ejercicio)).length;
    if (inf.filas.length) res.push({ comprobacion: 'Todas las fechas caen dentro del ejercicio', ok: fuera === 0, detalle: `${fuera} filas fuera de ${inf.ejercicio}` });
    // 8) filas del 1.1.1 completas: toda fila con lote lleva moneda de compra (o «-») y toda fila lleva sus tres importes
    const f111 = inf.filas.filter((r) => r.seccion === '1.1.1');
    if (f111.length) {
      const sinMoneda = f111.filter((r) => r.compra_entrada && r.compra_entrada.length && !r.moneda_compra).length;
      const sinImportes = f111.filter((r) => r.importes_leidos !== undefined).length;
      res.push({ comprobacion: 'Filas del 1.1.1 completas (moneda de compra y tres importes)', ok: sinMoneda === 0 && sinImportes === 0,
        detalle: `${f111.length} filas, ${sinMoneda} con origen del lote y sin moneda de compra, ${sinImportes} sin sus tres importes` });
    }
    // 9) fila a fila: resultado = valor de venta − coste (CoinTracking redondea cada importe: se admite 1 céntimo)
    const conRes = inf.filas.filter((r) => /^1\./.test(r.seccion || '') && typeof r.resultado === 'number' && typeof r.ingresos === 'number' && typeof r.coste === 'number');
    if (conRes.length) {
      const mal = conRes.filter((r) => Math.abs(cent(r.ingresos) - cent(r.coste) - cent(r.resultado)) > 1).length;
      res.push({ comprobacion: 'Fila a fila: resultado = valor de venta − coste (apartado 1)', ok: mal === 0, detalle: `${conRes.length} filas, ${mal} sin cuadrar` });
    }
    return res;
  }

  // _campos solo se exporta para las pruebas (convierte una fila de celdas con posición en campos).
  return { VERSION, leerInforme, comprobar, CLAVES_RESUMEN, TIPO_A_RESUMEN, CATEGORIAS, grupoDeTipo, sumaEur, fmt, fechaIso, _campos: campos };
});
