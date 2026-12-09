/*
 * buscador_cointracking.js — Buscador de cifras sobre un informe leído por lector_cointracking.js (Acros 11)
 *
 *   negritas(informe)                las líneas «Suma:» en negrita, y su resumen por moneda y por contrapartida
 *   buscar(informe, consulta)        cifra o lista según unos campos (apartado, activo, categoría, tipo, cifra, agrupar…)
 *   CATALOGO / concepto(...)         conceptos con nombre ya definidos (los fijos del área saldrán de aquí)
 *   interpretar(texto, informe)      convierte una frase («resultado de BTC a euros») en una consulta
 *   radiografia(informe)             datos curiosos y de control
 *   frases(informe, ids, idioma)     frases para el cliente
 *   resumenAcros(informe, mapa)      el JSON que guarda Acros en entregas.resumen
 *   comparar(a, b, ids)              dos ejercicios, concepto a concepto
 *
 * Regla: si la cifra pedida está impresa en el PDF se devuelve esa (fuente «impreso», con su página).
 * Si no, se suma lo impreso («suma_impresos») y, solo si no hay otra, las filas («suma_filas»),
 * que puede variar algún céntimo porque CoinTracking suma sin redondear.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BuscadorCT = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const cent = (x) => Math.round(x * 100);
  const suma = (arr) => arr.reduce((a, x) => a + cent(x), 0) / 100;
  const eur = (x, dec) => {
    dec = dec === undefined ? 2 : dec;
    const s = Math.abs(x).toFixed(dec).split('.');
    return (x < 0 ? '-' : '') + s[0].replace(/\B(?=(\d{3})+(?!\d))/g, '.') + (dec ? ',' + s[1] : '');
  };
  const sinAcentos = (s) => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
  const lista = (v) => (v === undefined || v === null || v === '' ? null : Array.isArray(v) ? v : [v]);

  const SECCION = { operaciones: '1.1.1', futuros: '1.3', ingresos: '2', no_imponibles: '3', perdidas_robos: '4.3' };
  const NOMBRE_APARTADO = {
    operaciones: 'Operaciones al contado (1.1.1)', futuros: 'Margen, derivados y futuros (1.3)', ingresos: 'Ingresos (2)',
    no_imponibles: 'Ingresos no imponibles (3)', perdidas_robos: 'Monedas perdidas y robadas (4.3)',
    total: 'Resultado total (contado + regalos + NFT + futuros)', resumen: 'Línea del resumen',
  };
  const CAT_ALIAS = {
    cripto: 'Cripto -> Cripto', fiat: 'Cripto -> FIAT', eur: 'Cripto -> FIAT', bienes: 'Cripto -> Bienes y servicios',
    nft: 'Cripto -> NFT', otras: 'Otras',
  };
  const TIPO_A_RESUMEN = {
    'Airdrop': 'ingresos.airdrops', 'Ingresos': 'ingresos.ingresos', 'Ingresos por intereses': 'ingresos.intereses',
    'Otro ingreso': 'ingresos.otros', 'Recompensa / Bonificación': 'ingresos.recompensas_bonus',
    'Recompensas de LP': 'ingresos.recompensas_liquidez', 'Staking': 'ingresos.staking',
    'Ingresos por préstamos': 'ingresos.prestamos',
  };
  const RE_ESTABLE = /^(USDT|USDC|DAI|BUSD|FDUSD|TUSD|USDE|PYUSD|EURC|EURT|EURS|USDP|USDD|USD1|EURI)\d?$/;
  const MESES = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];

  // --- Normalizar la consulta -----------------------------------------------------
  function normalizar(q) {
    const c = Object.assign({ apartado: 'operaciones' }, q || {});
    if (c.categoria) c.categoria = CAT_ALIAS[sinAcentos(String(c.categoria))] || c.categoria;
    const deIngreso = c.apartado === 'ingresos' || c.apartado === 'no_imponibles' || c.apartado === 'perdidas_robos';
    if (!c.cifra) c.cifra = deIngreso ? 'valor' : 'resultado';
    if (deIngreso && (c.cifra === 'resultado' || c.cifra === 'valor_venta')) c.cifra = 'valor';
    if (!deIngreso && c.cifra === 'valor') c.cifra = 'resultado';
    if (c.mes && /^\d{1,2}$/.test(String(c.mes))) c.mes = String(c.mes).padStart(2, '0');
    for (const k of Object.keys(c)) if (c[k] === '' || c[k] === null || c[k] === undefined || c[k] === false) delete c[k];
    return c;
  }

  const CAMPO = { resultado: 'resultado', valor_venta: 'ingresos', coste: 'coste', valor: 'valor', cantidad: 'cantidad_num' };

  function filasDe(inf, c) {
    const sec = SECCION[c.apartado];
    const activos = lista(c.activo), tipos = lista(c.tipo), exs = lista(c.exchange);
    const ejer = String(inf.ejercicio);
    return inf.filas.filter((r) => {
      if (r.seccion !== sec) return false;
      const act = r.activo || r.divisa;
      if (activos && !activos.includes(act)) return false;
      if (c.categoria && r.categoria !== c.categoria) return false;
      if (tipos && !tipos.includes(r.tipo)) return false;
      if (c.grupo && r.grupo !== c.grupo) return false;
      if (exs) {
        const donde = r.exchange_bloque ? [r.exchange_bloque] : r.intercambio ? [r.intercambio] : (r.compra_entrada || []);
        if (!donde.some((e) => exs.includes(e))) return false;
      }
      if (c.contrapartida && r.moneda_compra !== c.contrapartida) return false;
      if (c.mes && r.fecha_iso.slice(5, 7) !== String(c.mes).slice(-2)) return false;
      if (c.trimestre && Math.ceil(parseInt(r.fecha_iso.slice(5, 7), 10) / 3) !== Number(c.trimestre)) return false;
      if (c.desde && r.fecha_iso < c.desde) return false;
      if (c.hasta && r.fecha_iso > c.hasta) return false;
      if (c.signo === 'ganancias' && !((r.resultado !== undefined ? r.resultado : r.valor) > 0)) return false;
      if (c.signo === 'perdidas' && !((r.resultado !== undefined ? r.resultado : r.valor) < 0)) return false;
      if (c.sin_coste && r.fecha_adq) return false;
      if (c.nota && !sinAcentos(r.nota || '').includes(sinAcentos(c.nota))) return false;
      if (c.tenencia_min !== undefined || c.tenencia_max !== undefined) {
        const d = diasTenencia(r);
        if (d === null) return false;
        if (c.tenencia_min !== undefined && d < c.tenencia_min) return false;
        if (c.tenencia_max !== undefined && d > c.tenencia_max) return false;
      }
      return ejer ? true : true;
    });
  }

  function diasTenencia(r) {
    if (!r.fecha_adq || !r.fecha_iso) return null;
    const a = r.fecha_adq;
    const ini = Date.UTC(+a.slice(6, 10), +a.slice(3, 5) - 1, +a.slice(0, 2));
    const fin = Date.UTC(+r.fecha_iso.slice(0, 4), +r.fecha_iso.slice(5, 7) - 1, +r.fecha_iso.slice(8, 10));
    return Math.round((fin - ini) / 86400000);
  }

  function claveGrupo(r, por) {
    switch (por) {
      case 'activo': return r.activo || r.divisa || '';
      case 'categoria': return r.categoria || '';
      case 'tipo': return r.tipo || '';
      case 'grupo': return r.grupo || '';
      case 'mes': return r.fecha_iso.slice(0, 7);
      case 'trimestre': return `${r.fecha_iso.slice(0, 4)}-T${Math.ceil(parseInt(r.fecha_iso.slice(5, 7), 10) / 3)}`;
      case 'dia': return r.fecha_iso;
      case 'exchange': return r.exchange_bloque || r.intercambio || (r.compra_entrada || []).join(', ') || '(sin lote)';
      case 'contrapartida': return r.moneda_compra || '';
      default: return '';
    }
  }

  function medir(fs, cifra) {
    if (cifra === 'n') return fs.length;
    const k = CAMPO[cifra];
    if (cifra === 'cantidad') return fs.reduce((a, r) => a + (r[k] || 0), 0);
    return suma(fs.map((r) => r[k] || 0));
  }

  const pags = (fs) => [...new Set(fs.map((r) => r.pagina))].sort((a, b) => a - b);
  const IDX = { coste: 0, valor_venta: 1, resultado: 2 };
  const soloClaves = (c, permitidas) => Object.keys(c).every((k) => ['apartado', 'cifra', 'agrupar', 'orden', 'top'].includes(k) || permitidas.includes(k));
  const unico = (v) => (Array.isArray(v) ? (v.length === 1 ? v[0] : null) : v);

  // --- Cifra impresa (o suma de impresas) cuando existe -----------------------------
  function impresa(inf, c) {
    const R = inf.resumen, P = inf.resumen_pagina || {};
    if (!Object.keys(R).length) return null;
    const delResumen = (k) => ({ valor: R[k], fuente: 'impreso', donde: `Resumen, pág. ${P[k]}: «${(inf.resumen_etiquetas || {})[k] || k}»`, paginas: [P[k]] });
    const euros = c.cifra === 'resultado' || c.cifra === 'valor_venta' || c.cifra === 'coste' || c.cifra === 'valor';
    if (!euros) return null;

    if (c.apartado === 'resumen') return c.clave in R ? delResumen(c.clave) : null;
    if (c.apartado === 'total') return soloClaves(c, []) && c.cifra === 'resultado' ? delResumen('caja.total_gp') : null;

    if (c.apartado === 'operaciones') {
      const act = unico(c.activo);
      if (soloClaves(c, [])) return delResumen({ resultado: 'contado.gp', valor_venta: 'contado.precio_venta', coste: 'contado.coste' }[c.cifra]);
      if (soloClaves(c, ['categoria']) && inf.totales_categoria[c.categoria]) {
        const t = inf.totales_categoria[c.categoria];
        return { valor: { resultado: t.resultado, valor_venta: t.ingresos, coste: t.coste }[c.cifra], fuente: 'impreso', donde: `Totales por categoría, pág. ${t.pagina}: «${c.categoria}»`, paginas: [t.pagina] };
      }
      if (act && soloClaves(c, ['activo', 'categoria'])) {
        const sts = inf.subtotales.filter((s) => s.seccion === '1.1.1' && s.bloque.activo === act && (!c.categoria || s.bloque.bloque_categoria === c.categoria) && s.importes.length === 3);
        if (!sts.length) return { valor: 0, fuente: 'impreso', donde: `No hay ningún bloque de ${act}${c.categoria ? ' en ' + c.categoria : ''}`, paginas: [], vacio: true };
        const v = suma(sts.map((s) => s.importes[IDX[c.cifra]]));
        if (sts.length === 1) return { valor: v, fuente: 'impreso', donde: `«Suma:» del bloque ${sts[0].bloque.bloque_categoria} | ${act}, pág. ${sts[0].pagina}`, paginas: [sts[0].pagina] };
        return { valor: v, fuente: 'suma_impresos', donde: `Suma de ${sts.length} «Suma:» impresas de ${act} (${sts.map((s) => s.bloque.bloque_categoria.replace('Cripto -> ', '')).join(', ')})`, paginas: sts.map((s) => s.pagina) };
      }
      return null;
    }
    if (c.apartado === 'futuros') {
      if (soloClaves(c, [])) return delResumen({ resultado: 'derivados.gp', valor_venta: 'derivados.ganancias', coste: 'derivados.perdidas' }[c.cifra]);
      if (soloClaves(c, ['signo']) && c.cifra === 'resultado') return delResumen(c.signo === 'ganancias' ? 'derivados.ganancias' : 'derivados.perdidas');
      const ex = unico(c.exchange), act = unico(c.activo);
      if ((ex || act) && soloClaves(c, ['exchange', 'activo'])) {
        const sts = inf.subtotales.filter((s) => s.seccion === '1.3' && (!ex || s.bloque.exchange_bloque === ex) && (!act || s.bloque.activo === act) && s.importes.length === 3);
        if (!sts.length) return null;
        const v = suma(sts.map((s) => s.importes[IDX[c.cifra]]));
        return { valor: v, fuente: sts.length === 1 ? 'impreso' : 'suma_impresos', donde: sts.length === 1 ? `«Suma:» del bloque ${sts[0].bloque.exchange_bloque} | ${sts[0].bloque.activo}, pág. ${sts[0].pagina}` : `Suma de ${sts.length} «Suma:» impresas`, paginas: sts.map((s) => s.pagina) };
      }
      return null;
    }
    if (c.apartado === 'ingresos') {
      if (soloClaves(c, [])) return delResumen('ingresos.total');
      const t = unico(c.tipo);
      if (t && soloClaves(c, ['tipo']) && TIPO_A_RESUMEN[t]) return delResumen(TIPO_A_RESUMEN[t]);
      return null;
    }
    if (c.apartado === 'no_imponibles') return soloClaves(c, []) ? delResumen('no_imponibles.total') : null;
    if (c.apartado === 'perdidas_robos') return soloClaves(c, []) ? delResumen('otros.monedas_perdidas') : null;
    return null;
  }

  /**
   * Busca una cifra (o una lista, si se pide «agrupar») en un informe.
   */
  function buscar(inf, consulta) {
    const c = normalizar(consulta);
    const res = { consulta: c, descripcion: describir(c), valor: null, unidad: c.cifra === 'n' ? 'operaciones' : c.cifra === 'cantidad' ? 'unidades' : 'EUR', fuente: null, donde: '', paginas: [], n: 0, avisos: [] };
    const conFilas = SECCION[c.apartado];
    const fs = conFilas ? filasDe(inf, c) : [];
    res.n = fs.length;
    if (conFilas && inf.solo_resumen) res.avisos.push('Este PDF no trae el detalle de transacciones: solo se pueden dar las cifras del resumen.');
    if (c.cifra === 'cantidad' && new Set(fs.map((r) => r.activo || r.divisa)).size > 1 && c.agrupar !== 'activo') res.avisos.push('Se están sumando cantidades de monedas distintas: agrupa por moneda.');

    if (c.agrupar && conFilas) {
      const mapa = new Map();
      for (const r of fs) {
        const k = claveGrupo(r, c.agrupar);
        if (!mapa.has(k)) mapa.set(k, []);
        mapa.get(k).push(r);
      }
      let grupos = [...mapa.entries()].map(([clave, g]) => {
        // cifra impresa del grupo, si la hay
        const sub = Object.assign({}, c); delete sub.agrupar; delete sub.orden; delete sub.top;
        if (c.agrupar === 'activo') sub.activo = clave;
        else if (c.agrupar === 'categoria') sub.categoria = clave;
        else if (c.agrupar === 'tipo') sub.tipo = clave;
        else if (c.agrupar === 'exchange' && c.apartado !== 'operaciones') sub.exchange = clave;
        else sub._fila = true;
        const imp = sub._fila ? null : impresa(inf, sub);
        if (imp && !imp.vacio) return { clave, valor: imp.valor, n: g.length, fuente: imp.fuente, paginas: imp.paginas };
        return { clave, valor: medir(g, c.cifra), n: g.length, fuente: 'suma_filas', paginas: pags(g) };
      });
      const orden = c.orden || (['mes', 'trimestre', 'dia'].includes(c.agrupar) ? 'clave' : 'mayor');
      grupos.sort((a, b) => (orden === 'clave' ? String(a.clave).localeCompare(String(b.clave)) : orden === 'menor' ? a.valor - b.valor : b.valor - a.valor));
      res.total_grupos = grupos.length;
      if (c.top) grupos = grupos.slice(0, Number(c.top));
      res.grupos = grupos;
      const fuentes = new Set(grupos.map((g) => g.fuente));
      res.fuente = fuentes.size === 1 ? [...fuentes][0] : 'mixta';
      res.paginas = pags(fs);
      const total = buscar(inf, Object.assign({}, c, { agrupar: undefined, orden: undefined, top: undefined }));
      res.valor = total.valor; res.valor_fuente = total.fuente; res.donde = total.donde;
      return res;
    }

    const imp = impresa(inf, c);
    if (imp) {
      Object.assign(res, { valor: imp.valor, fuente: imp.fuente, donde: imp.donde, paginas: imp.paginas });
      if (c.apartado === 'no_imponibles' && inf.filas.some((r) => r.seccion === '3' && /^Otro ingreso/.test(r.tipo))) res.avisos.push('CoinTracking no suma en el resumen los «Otro ingreso (no imponible)»; el detalle tiene más importe.');
      return res;
    }
    if (!conFilas) { res.avisos.push('No hay ninguna cifra para esta consulta.'); return res; }
    res.valor = medir(fs, c.cifra);
    res.fuente = c.cifra === 'n' ? 'recuento' : 'suma_filas';
    res.donde = fs.length ? `Suma de ${fs.length} filas del apartado ${SECCION[c.apartado]}` : 'Ninguna fila cumple los filtros';
    res.paginas = pags(fs);
    return res;
  }

  // Filas que hay detrás de una consulta (para enseñarlas al asesor)
  function filas(inf, consulta) {
    const c = normalizar(consulta);
    return SECCION[c.apartado] ? filasDe(inf, c) : [];
  }

  function describir(c) {
    const cifra = { resultado: 'Resultado', valor_venta: 'Valor de venta', coste: 'Coste de adquisición', valor: 'Valor', cantidad: 'Cantidad', n: 'Número de operaciones' }[c.cifra] || c.cifra;
    if (c.apartado === 'resumen') return `Línea del resumen «${c.clave}»`;
    if (c.apartado === 'total') return 'Resultado total (contado + regalos + NFT + futuros)';
    const p = [];
    const ap = { operaciones: 'de las operaciones al contado', futuros: 'de futuros y derivados', ingresos: 'de los ingresos', no_imponibles: 'de los ingresos no imponibles', perdidas_robos: 'de monedas perdidas y robadas' }[c.apartado];
    p.push(`${cifra} ${ap}`);
    if (c.activo) p.push(`de ${lista(c.activo).join(', ')}`);
    if (c.categoria) p.push(`en ${c.categoria}`);
    if (c.tipo) p.push(`de tipo ${lista(c.tipo).join(', ')}`);
    if (c.grupo) p.push({ comision: 'solo comisiones', venta: 'solo ventas y permutas', gasto: 'solo gastos', futuros: 'solo pérdidas de futuros pagadas en cripto', otros: 'solo otras salidas' }[c.grupo] || c.grupo);
    if (c.exchange) p.push(`${c.apartado === 'operaciones' ? 'con lote procedente de' : 'en'} ${lista(c.exchange).join(', ')}`);
    if (c.contrapartida) p.push(`a cambio de ${c.contrapartida}`);
    if (c.mes) p.push(`en ${MESES[parseInt(String(c.mes).slice(-2), 10) - 1]}`);
    if (c.trimestre) p.push(`en el trimestre ${c.trimestre}`);
    if (c.desde) p.push(`desde ${c.desde}`);
    if (c.hasta) p.push(`hasta ${c.hasta}`);
    if (c.signo) p.push(c.signo === 'ganancias' ? 'solo las que dan ganancia' : 'solo las que dan pérdida');
    if (c.sin_coste) p.push('sin fecha de adquisición (coste 0)');
    if (c.tenencia_min !== undefined) p.push(`con más de ${c.tenencia_min} días de tenencia`);
    if (c.tenencia_max !== undefined) p.push(`con menos de ${c.tenencia_max} días de tenencia`);
    if (c.nota) p.push(`con «${c.nota}» en la nota`);
    if (c.agrupar) p.push(`, por ${{ activo: 'moneda', categoria: 'contrapartida', tipo: 'tipo', grupo: 'grupo', mes: 'mes', trimestre: 'trimestre', dia: 'día', exchange: 'exchange', contrapartida: 'moneda recibida' }[c.agrupar]}`);
    if (c.top) p.push(`(los ${c.top} ${c.orden === 'menor' ? 'menores' : 'mayores'})`);
    return p.join(' ').replace(' ,', ',');
  }

  // Valores disponibles en un informe, para rellenar los desplegables
  function opciones(inf) {
    const set = (fn, sec) => [...new Set(inf.filas.filter((r) => !sec || sec.includes(r.seccion)).map(fn).filter(Boolean))].sort();
    return {
      activos_operaciones: set((r) => r.activo, ['1.1.1']),
      activos_futuros: set((r) => r.activo, ['1.3']),
      activos_ingresos: set((r) => r.divisa, ['2', '3']),
      categorias: Object.keys(inf.totales_categoria).filter((c) => inf.filas.some((r) => r.categoria === c)),
      tipos_operaciones: set((r) => r.tipo, ['1.1.1']),
      tipos_ingresos: set((r) => r.tipo, ['2']),
      tipos_no_imponibles: set((r) => r.tipo, ['3']),
      exchanges_futuros: set((r) => r.exchange_bloque, ['1.3']),
      exchanges_ingresos: set((r) => r.intercambio, ['2', '3']),
      exchanges_origen: [...new Set(inf.filas.filter((r) => r.seccion === '1.1.1').flatMap((r) => r.compra_entrada || []))].sort(),
      meses: set((r) => r.fecha_iso.slice(5, 7)),
    };
  }


  // --- Las líneas en negrita («Suma:») que van a la declaración -------------------------
  /**
   * Devuelve las líneas «Suma:» del apartado 1.1.1 tal como están impresas (una por contrapartida y moneda),
   * su resumen por moneda (suma de las impresas) y por contrapartida (total impreso por CoinTracking).
   */
  function negritas(inf) {
    const ORDEN = ['Cripto -> Cripto', 'Cripto -> FIAT', 'Cripto -> Bienes y servicios', 'Cripto -> NFT', 'Otras'];
    const lineas = inf.subtotales.filter((s) => s.seccion === '1.1.1' && s.importes.length === 3 && s.bloque.activo)
      .map((s) => ({ categoria: s.bloque.bloque_categoria, activo: s.bloque.activo, coste: s.importes[0], valor_venta: s.importes[1], resultado: s.importes[2], pagina: s.pagina }));
    const monedas = [...new Set(lineas.map((l) => l.activo))].sort();
    const por_moneda = monedas.map((a) => {
      const ls = lineas.filter((l) => l.activo === a);
      return { activo: a, coste: suma(ls.map((l) => l.coste)), valor_venta: suma(ls.map((l) => l.valor_venta)), resultado: suma(ls.map((l) => l.resultado)), lineas: ls.length, fuente: ls.length === 1 ? 'impreso' : 'suma_impresos', paginas: ls.map((l) => l.pagina) };
    });
    const por_categoria = ORDEN.filter((c) => inf.totales_categoria[c] || lineas.some((l) => l.categoria === c)).map((c) => {
      const ls = lineas.filter((l) => l.categoria === c);
      const sumaNeg = { coste: suma(ls.map((l) => l.coste)), valor_venta: suma(ls.map((l) => l.valor_venta)), resultado: suma(ls.map((l) => l.resultado)) };
      const t = inf.totales_categoria[c];
      const imp = t ? { coste: t.coste, valor_venta: t.ingresos, resultado: t.resultado } : sumaNeg;
      return Object.assign({ categoria: c, lineas: ls.length, fuente: t ? 'impreso' : 'suma_impresos', pagina: t ? t.pagina : null, suma_de_negritas: sumaNeg,
        descuadre: suma([imp.resultado, -sumaNeg.resultado]) }, imp);
    }).filter((c) => c.lineas || c.coste || c.valor_venta || c.resultado);
    const R_ = inf.resumen;
    const total = 'contado.gp' in R_ ? { coste: R_['contado.coste'], valor_venta: R_['contado.precio_venta'], resultado: R_['contado.gp'], fuente: 'impreso', pagina: (inf.resumen_pagina || {})['contado.gp'] } : null;
    const futuros = inf.subtotales.filter((s) => s.seccion === '1.3' && s.importes.length === 3 && s.bloque.activo)
      .map((s) => ({ exchange: s.bloque.exchange_bloque, activo: s.bloque.activo, perdidas: s.importes[0], ganancias: s.importes[1], resultado: s.importes[2], pagina: s.pagina }));
    const total_futuros = 'derivados.gp' in R_ ? { perdidas: -R_['derivados.perdidas'], ganancias: R_['derivados.ganancias'], resultado: R_['derivados.gp'], fuente: 'impreso', pagina: (inf.resumen_pagina || {})['derivados.gp'] } : null;
    return { ejercicio: inf.ejercicio, lineas, por_moneda, por_categoria, total, futuros, total_futuros };
  }

  const CLAVE_RENTA = { 'Cripto -> FIAT': 'F', 'Cripto -> Cripto': 'N', 'Cripto -> Bienes y servicios': 'B', 'Cripto -> NFT': 'O', 'Otras': '' };
  /**
   * Filas de ganancias y pérdidas listas para la declaración, ordenadas por el valor absoluto del resultado.
   *   detalle: 'moneda' (una fila por moneda, lo habitual) o 'moneda_contrapartida' (una por cada línea en negrita)
   *   umbral:  las filas con |resultado| por debajo se apartan y se suman en «resto»
   */
  function filasRenta(inf, op) {
    op = op || {};
    const n = negritas(inf);
    const base = op.detalle === 'moneda_contrapartida'
      ? n.lineas.map((l) => Object.assign({ clave: CLAVE_RENTA[l.categoria] || '', fuente: 'impreso', paginas: [l.pagina] }, l))
      : n.por_moneda.map((m) => Object.assign({}, m));
    base.sort((a, b) => Math.abs(b.resultado) - Math.abs(a.resultado) || String(a.activo).localeCompare(String(b.activo)));
    const umbral = Number(op.umbral) || 0;
    const filas = base.filter((f) => Math.abs(f.resultado) >= umbral);
    const fuera = base.filter((f) => Math.abs(f.resultado) < umbral);
    const tot = (fs) => ({ filas: fs.length, coste: suma(fs.map((f) => f.coste)), valor_venta: suma(fs.map((f) => f.valor_venta)), resultado: suma(fs.map((f) => f.resultado)) });
    return { ejercicio: n.ejercicio, detalle: op.detalle === 'moneda_contrapartida' ? 'moneda_contrapartida' : 'moneda', umbral, filas, incluido: tot(filas), resto: tot(fuera), resto_filas: fuera, total_impreso: n.total };
  }

  // Dónde va cada línea del resumen en la declaración. PROPUESTA: la decide el asesor.
  const DESTINOS_RENTA = [
    { id: 'gp_monedas', nombre: 'Ganancias y pérdidas por transmisión de monedas virtuales', base: 'ahorro', casillas: '1800 a 1814', claves: ['caja.contado_gp'] },
    { id: 'gp_otros', nombre: 'Ganancias y pérdidas de futuros y derivados (otros elementos patrimoniales)', base: 'ahorro', casillas: '1626, clave 4', claves: ['caja.derivados_gp', 'caja.nft_gp', 'caja.regalos_gp'] },
    { id: 'rcm', nombre: 'Rendimientos del capital mobiliario (staking, lending, liquidez)', base: 'ahorro', casillas: '0033', claves: ['ingresos.staking', 'ingresos.intereses', 'ingresos.prestamos', 'ingresos.recompensas_liquidez', 'ingresos.masternodes', 'ingresos.dividendos'] },
    { id: 'gp_general', nombre: 'Ganancias que no derivan de transmisión (airdrops, bonus)', base: 'general', casillas: '0304', claves: ['ingresos.airdrops', 'ingresos.recompensas_bonus'] },
    { id: 'revisar', nombre: 'A revisar caso por caso (tipos genéricos de CoinTracking)', base: 'depende', casillas: '', claves: ['ingresos.ingresos', 'ingresos.otros', 'otros.regalos_recibidos'] },
    { id: 'actividad', nombre: 'Minería (actividad económica)', base: 'general', casillas: 'apartado de actividades económicas', claves: ['ingresos.mineria', 'otros.mineria_comercial', 'otros.acunado'] },
    { id: 'perdidas', nombre: 'Monedas perdidas o robadas (solo si se cumplen los requisitos)', base: 'general', casillas: '', claves: ['otros.monedas_perdidas', 'otros.monedas_robadas'] },
    { id: 'fuera', nombre: 'No van a la renta como renta', base: 'ninguna', casillas: '', claves: ['no_imponibles.total', 'otros.donaciones'] },
  ];
  /** Suma las líneas del resumen (página 2 y 3) según su destino en la declaración. */
  function destinosRenta(inf, destinos) {
    const R_ = inf.resumen, E_ = inf.resumen_etiquetas || {}, P_ = inf.resumen_pagina || {};
    return (destinos || DESTINOS_RENTA).map((d) => {
      const lineas = d.claves.filter((k) => k in R_).map((k) => ({ clave: k, etiqueta: E_[k] || k, importe: R_[k], pagina: P_[k] }));
      return Object.assign({}, d, { lineas, importe: suma(lineas.map((l) => l.importe)), fuente: lineas.filter((l) => l.importe).length > 1 ? 'suma_impresos' : 'impreso' });
    });
  }

  // --- Catálogo de conceptos ------------------------------------------------------
  const R = (clave) => ({ apartado: 'resumen', clave });
  const CATALOGO = [
    // Resultado de operaciones
    { id: 'total.resultado', grupo: 'Resultado de operaciones', nombre: 'Resultado total (contado + regalos + NFT + futuros)', consulta: { apartado: 'total' } },
    { id: 'op.resultado', grupo: 'Resultado de operaciones', nombre: 'Resultado de operaciones al contado', consulta: { apartado: 'operaciones' } },
    { id: 'op.valor_venta', grupo: 'Resultado de operaciones', nombre: 'Valor de venta total', consulta: { apartado: 'operaciones', cifra: 'valor_venta' } },
    { id: 'op.coste', grupo: 'Resultado de operaciones', nombre: 'Coste de adquisición total', consulta: { apartado: 'operaciones', cifra: 'coste' } },
    { id: 'op.a_cripto', grupo: 'Resultado de operaciones', nombre: 'Resultado de permutas (cripto a cripto)', consulta: { apartado: 'operaciones', categoria: 'Cripto -> Cripto' } },
    { id: 'op.a_fiat', grupo: 'Resultado de operaciones', nombre: 'Resultado de ventas a euros', consulta: { apartado: 'operaciones', categoria: 'Cripto -> FIAT' } },
    { id: 'op.a_fiat.valor_venta', grupo: 'Resultado de operaciones', nombre: 'Euros obtenidos vendiendo cripto', consulta: { apartado: 'operaciones', categoria: 'Cripto -> FIAT', cifra: 'valor_venta' } },
    { id: 'op.bienes', grupo: 'Resultado de operaciones', nombre: 'Resultado de comisiones y gastos pagados en cripto', consulta: { apartado: 'operaciones', categoria: 'Cripto -> Bienes y servicios' } },
    { id: 'op.otras', grupo: 'Resultado de operaciones', nombre: 'Resultado de «Otras» (divisas distintas del euro)', consulta: { apartado: 'operaciones', categoria: 'Otras' } },
    { id: 'op.ganancias', grupo: 'Resultado de operaciones', nombre: 'Suma de las operaciones con ganancia', consulta: { apartado: 'operaciones', signo: 'ganancias' } },
    { id: 'op.perdidas', grupo: 'Resultado de operaciones', nombre: 'Suma de las operaciones con pérdida', consulta: { apartado: 'operaciones', signo: 'perdidas' } },
    { id: 'op.n_ventas', grupo: 'Resultado de operaciones', nombre: 'Número de ventas y permutas', consulta: { apartado: 'operaciones', grupo: 'venta', cifra: 'n' } },
    { id: 'op.comisiones.pagado', grupo: 'Resultado de operaciones', nombre: 'Comisiones pagadas en cripto (valor en euros)', consulta: { apartado: 'operaciones', grupo: 'comision', cifra: 'valor_venta' } },
    { id: 'op.comisiones.n', grupo: 'Resultado de operaciones', nombre: 'Número de comisiones pagadas en cripto', consulta: { apartado: 'operaciones', grupo: 'comision', cifra: 'n' } },
    { id: 'op.largo_plazo.valor_venta', grupo: 'Resultado de operaciones', nombre: 'Valor vendido con más de un año de tenencia (lote más antiguo)', consulta: { apartado: 'operaciones', grupo: 'venta', tenencia_min: 366, cifra: 'valor_venta' } },
    { id: 'regalos.resultado', grupo: 'Resultado de operaciones', nombre: 'Resultado de regalos enviados', consulta: R('regalos.gp') },
    { id: 'nft.resultado', grupo: 'Resultado de operaciones', nombre: 'Resultado de operaciones con NFT', consulta: R('nft.gp') },
    // Por moneda (con parámetro)
    { id: 'moneda.resultado', grupo: 'Por moneda', nombre: 'Resultado de operaciones con {activo}', params: ['activo'], consulta: { apartado: 'operaciones' } },
    { id: 'moneda.a_fiat', grupo: 'Por moneda', nombre: 'Resultado de {activo} vendido a euros', params: ['activo'], consulta: { apartado: 'operaciones', categoria: 'Cripto -> FIAT' } },
    { id: 'moneda.a_fiat.valor_venta', grupo: 'Por moneda', nombre: 'Euros obtenidos vendiendo {activo}', params: ['activo'], consulta: { apartado: 'operaciones', categoria: 'Cripto -> FIAT', cifra: 'valor_venta' } },
    { id: 'moneda.a_cripto', grupo: 'Por moneda', nombre: 'Resultado de {activo} cambiado por otra cripto', params: ['activo'], consulta: { apartado: 'operaciones', categoria: 'Cripto -> Cripto' } },
    { id: 'moneda.bienes', grupo: 'Por moneda', nombre: 'Resultado de comisiones y gastos pagados en {activo}', params: ['activo'], consulta: { apartado: 'operaciones', categoria: 'Cripto -> Bienes y servicios' } },
    { id: 'moneda.valor_venta', grupo: 'Por moneda', nombre: 'Valor de venta de {activo}', params: ['activo'], consulta: { apartado: 'operaciones', cifra: 'valor_venta' } },
    { id: 'moneda.cantidad', grupo: 'Por moneda', nombre: 'Cantidad de {activo} que ha salido', params: ['activo'], consulta: { apartado: 'operaciones', cifra: 'cantidad' } },
    { id: 'moneda.ingresos', grupo: 'Por moneda', nombre: 'Ingresos recibidos en {activo}', params: ['activo'], consulta: { apartado: 'ingresos' } },
    { id: 'moneda.staking', grupo: 'Por moneda', nombre: 'Staking recibido en {activo}', params: ['activo'], consulta: { apartado: 'ingresos', tipo: 'Staking' } },
    // Futuros
    { id: 'fut.resultado', grupo: 'Futuros y derivados', nombre: 'Resultado de futuros y derivados', consulta: { apartado: 'futuros' } },
    { id: 'fut.ganancias', grupo: 'Futuros y derivados', nombre: 'Ganancias de futuros', consulta: R('derivados.ganancias') },
    { id: 'fut.perdidas', grupo: 'Futuros y derivados', nombre: 'Pérdidas de futuros', consulta: R('derivados.perdidas') },
    { id: 'fut.n', grupo: 'Futuros y derivados', nombre: 'Número de liquidaciones de futuros', consulta: { apartado: 'futuros', cifra: 'n' } },
    // Ingresos
    { id: 'ing.total', grupo: 'Ingresos', nombre: 'Total de ingresos', consulta: { apartado: 'ingresos' } },
    { id: 'ing.staking', grupo: 'Ingresos', nombre: 'Staking', consulta: R('ingresos.staking') },
    { id: 'ing.airdrops', grupo: 'Ingresos', nombre: 'Airdrops', consulta: R('ingresos.airdrops') },
    { id: 'ing.intereses', grupo: 'Ingresos', nombre: 'Intereses', consulta: R('ingresos.intereses') },
    { id: 'ing.prestamos', grupo: 'Ingresos', nombre: 'Préstamos', consulta: R('ingresos.prestamos') },
    { id: 'ing.lending', grupo: 'Ingresos', nombre: 'Lending (intereses + préstamos)', suma: ['ing.intereses', 'ing.prestamos'] },
    { id: 'ing.bonus', grupo: 'Ingresos', nombre: 'Recompensas y bonus', consulta: R('ingresos.recompensas_bonus') },
    { id: 'ing.liquidez', grupo: 'Ingresos', nombre: 'Recompensas de liquidez', consulta: R('ingresos.recompensas_liquidez') },
    { id: 'ing.ingresos', grupo: 'Ingresos', nombre: 'Ingresos (tipo «Ingresos»)', consulta: R('ingresos.ingresos') },
    { id: 'ing.otros', grupo: 'Ingresos', nombre: 'Otros ingresos', consulta: R('ingresos.otros') },
    { id: 'ing.mineria', grupo: 'Ingresos', nombre: 'Minería (no comercial)', consulta: R('ingresos.mineria') },
    { id: 'ing.dividendos', grupo: 'Ingresos', nombre: 'Dividendos', consulta: R('ingresos.dividendos') },
    { id: 'ing.masternodes', grupo: 'Ingresos', nombre: 'Masternodes', consulta: R('ingresos.masternodes') },
    { id: 'ing.n', grupo: 'Ingresos', nombre: 'Número de ingresos recibidos', consulta: { apartado: 'ingresos', cifra: 'n' } },
    // No imponibles y otros
    { id: 'noimp.total', grupo: 'No imponibles y otros', nombre: 'Ingresos no imponibles (resumen)', consulta: { apartado: 'no_imponibles' } },
    { id: 'noimp.detalle', grupo: 'No imponibles y otros', nombre: 'Ingresos no imponibles (suma del detalle)', consulta: { apartado: 'no_imponibles', tipo: ['Ingreso (no imponible)', 'Otro ingreso (no imponible)', 'Airdrop (no imponible)'] } },
    { id: 'otros.regalos_recibidos', grupo: 'No imponibles y otros', nombre: 'Regalos y propinas recibidos', consulta: R('otros.regalos_recibidos') },
    { id: 'otros.donaciones', grupo: 'No imponibles y otros', nombre: 'Donaciones enviadas', consulta: R('otros.donaciones') },
    { id: 'otros.perdidas', grupo: 'No imponibles y otros', nombre: 'Monedas perdidas', consulta: R('otros.monedas_perdidas') },
    { id: 'otros.robadas', grupo: 'No imponibles y otros', nombre: 'Monedas robadas', consulta: R('otros.monedas_robadas') },
    { id: 'otros.mineria_comercial', grupo: 'No imponibles y otros', nombre: 'Minería (comercial)', consulta: R('otros.mineria_comercial') },
    { id: 'otros.acunado', grupo: 'No imponibles y otros', nombre: 'Acuñado', consulta: R('otros.acunado') },
    // Control para el asesor
    { id: 'control.sin_coste.n', grupo: 'Control (asesor)', nombre: 'Ventas sin fecha de adquisición (coste 0): cuántas', consulta: { apartado: 'operaciones', sin_coste: true, cifra: 'n' } },
    { id: 'control.sin_coste.valor', grupo: 'Control (asesor)', nombre: 'Ventas sin fecha de adquisición (coste 0): valor de venta', consulta: { apartado: 'operaciones', sin_coste: true, cifra: 'valor_venta' } },
    { id: 'control.estables', grupo: 'Control (asesor)', nombre: 'Resultado que viene de stablecoins', especial: 'estables' },
    // Listas
    { id: 'lista.por_moneda', grupo: 'Listas', nombre: 'Resultado por moneda', consulta: { apartado: 'operaciones', agrupar: 'activo' } },
    { id: 'lista.top_ganadoras', grupo: 'Listas', nombre: 'Las 5 monedas con más ganancia', consulta: { apartado: 'operaciones', agrupar: 'activo', orden: 'mayor', top: 5 } },
    { id: 'lista.top_perdedoras', grupo: 'Listas', nombre: 'Las 5 monedas con más pérdida', consulta: { apartado: 'operaciones', agrupar: 'activo', orden: 'menor', top: 5 } },
    { id: 'lista.por_contrapartida', grupo: 'Listas', nombre: 'Resultado por contrapartida', consulta: { apartado: 'operaciones', agrupar: 'categoria' } },
    { id: 'lista.por_mes', grupo: 'Listas', nombre: 'Resultado de operaciones por mes', consulta: { apartado: 'operaciones', agrupar: 'mes' } },
    { id: 'lista.por_tipo', grupo: 'Listas', nombre: 'Resultado por tipo de operación', consulta: { apartado: 'operaciones', agrupar: 'tipo' } },
    { id: 'lista.futuros_por_exchange', grupo: 'Listas', nombre: 'Futuros por exchange', consulta: { apartado: 'futuros', agrupar: 'exchange' } },
    { id: 'lista.futuros_por_mes', grupo: 'Listas', nombre: 'Futuros por mes', consulta: { apartado: 'futuros', agrupar: 'mes' } },
    { id: 'lista.ingresos_por_tipo', grupo: 'Listas', nombre: 'Ingresos por tipo', consulta: { apartado: 'ingresos', agrupar: 'tipo' } },
    { id: 'lista.ingresos_por_moneda', grupo: 'Listas', nombre: 'Ingresos por moneda', consulta: { apartado: 'ingresos', agrupar: 'activo' } },
    { id: 'lista.ingresos_por_exchange', grupo: 'Listas', nombre: 'Ingresos por exchange', consulta: { apartado: 'ingresos', agrupar: 'exchange' } },
    { id: 'lista.ingresos_por_mes', grupo: 'Listas', nombre: 'Ingresos por mes', consulta: { apartado: 'ingresos', agrupar: 'mes' } },
  ];
  const POR_ID = Object.fromEntries(CATALOGO.map((c) => [c.id, c]));

  /**
   * Calcula un concepto del catálogo. Con parámetro: concepto(inf, 'moneda.resultado', { activo: 'BTC' })
   * o en una sola cadena: concepto(inf, 'moneda.resultado:BTC').
   */
  function concepto(inf, id, params) {
    let base = id;
    params = Object.assign({}, params || {});
    if (id.includes(':')) { const [b, p] = id.split(':'); base = b; params.activo = p; }
    const def = POR_ID[base];
    if (!def) throw new Error(`Concepto desconocido: ${id}`);
    const nombre = def.nombre.replace('{activo}', params.activo || '…');
    let r;
    if (def.suma) {
      const partes = def.suma.map((x) => concepto(inf, x));
      r = { valor: suma(partes.map((p) => p.valor || 0)), unidad: 'EUR', fuente: 'suma_impresos', donde: partes.map((p) => p.donde).join(' + '), paginas: [...new Set(partes.flatMap((p) => p.paginas))], n: 0, avisos: [] };
    } else if (def.especial === 'estables') {
      const sts = inf.subtotales.filter((s) => s.seccion === '1.1.1' && RE_ESTABLE.test(s.bloque.activo || '') && s.importes.length === 3);
      r = { valor: suma(sts.map((s) => s.importes[2])), unidad: 'EUR', fuente: 'suma_impresos', donde: `Suma de ${sts.length} «Suma:» impresas de stablecoins (${[...new Set(sts.map((s) => s.bloque.activo))].join(', ') || 'ninguna'})`, paginas: sts.map((s) => s.pagina), n: 0, avisos: [] };
    } else {
      if (def.params && !params.activo) throw new Error(`El concepto ${base} necesita una moneda`);
      r = buscar(inf, Object.assign({}, def.consulta, def.params ? { activo: params.activo } : {}));
    }
    return Object.assign({ id, nombre, grupo: def.grupo }, r);
  }

  // --- Texto libre -> consulta ------------------------------------------------------
  const NOMBRES_MONEDA = { bitcoin: 'BTC', bitcoins: 'BTC', ethereum: 'ETH', ether: 'ETH', solana: 'SOL', tether: 'USDT', cardano: 'ADA', ripple: 'XRP', dogecoin: 'DOGE', polkadot: 'DOT', litecoin: 'LTC', avalanche: 'AVAX', chainlink: 'LINK', polygon: 'POL', matic: 'MATIC' };
  const NO_MONEDA = new Set(['a', 'de', 'del', 'la', 'el', 'en', 'con', 'por', 'y', 'o', 'eur', 'euro', 'euros', 'fiat', 'total', 'top', 'mes', 'los', 'las', 'un', 'una', 'que', 'sin', 'mas', 'al', 'no', 'lo', 'se', 'me', 'mi', 'su', 'ha', 'he', 'es', 'ni', 'ya', 't1', 't2', 't3', 't4', 'nft', 'id', 'cripto']);

  function interpretar(texto, inf) {
    const t = ' ' + sinAcentos(texto).replace(/[¿?¡!.,;:()«»"]/g, ' ').replace(/\s+/g, ' ').trim() + ' ';
    const c = {};
    const notas = [];
    const hay = (re) => re.test(t);
    const op = inf ? opciones(inf) : null;

    // apartado y tipo
    if (hay(/ no imponible/)) c.apartado = 'no_imponibles';
    else if (hay(/ (futuros?|derivados?|margen|perpetuos?|apalanca)/)) c.apartado = 'futuros';
    else if (hay(/ (monedas? )?(robad|perdidas? y robad|monedas? perdid)/)) c.apartado = 'perdidas_robos';
    else if (hay(/ (staking|stake) /)) { c.apartado = 'ingresos'; c.tipo = 'Staking'; }
    else if (hay(/ airdrops? /)) { c.apartado = 'ingresos'; c.tipo = 'Airdrop'; }
    else if (hay(/ (interes(es)?|lending|earn) /)) { c.apartado = 'ingresos'; c.tipo = 'Ingresos por intereses'; }
    else if (hay(/ (bonus|bonificacion(es)?|recompensas?|rewards?|cashback) /)) { c.apartado = 'ingresos'; c.tipo = hay(/ (liquidez|lp|pool) /) ? 'Recompensas de LP' : 'Recompensa / Bonificación'; }
    else if (hay(/ (liquidez|liquidity|pools?) /) && !hay(/ proporcionar /)) { c.apartado = 'ingresos'; c.tipo = 'Recompensas de LP'; }
    else if (hay(/ (ingresos?|ingresado|rendimientos?) /)) c.apartado = 'ingresos';
    else if (hay(/ (resultado|ganancias?|perdidas?|balance|ganado|perdido) (total|global|de todo|final)/) || hay(/ (total|todo) (ganado|perdido|del ano)/)) c.apartado = 'total';
    else c.apartado = 'operaciones';

    // contrapartida y grupo
    if (c.apartado === 'operaciones') {
      if (hay(/ (a|en|por|contra|convertid\w* a|vendid\w* a|pasad\w* a) (eur|euros?|fiat|dinero) /)) c.categoria = 'Cripto -> FIAT';
      else if (hay(/ (a|por|contra) (otras? )?criptos? /) || hay(/ permutas? /)) c.categoria = 'Cripto -> Cripto';
      else if (hay(/ (comision(es)?|fees?) /)) c.grupo = 'comision';
      else if (hay(/ (gastos?|bienes|servicios|pagos?) /)) c.categoria = 'Cripto -> Bienes y servicios';
      if (hay(/ sin (coste|fecha de adquisicion|compra)| coste (0|cero) /)) c.sin_coste = true;
      if (hay(/ (mas de un ano|largo plazo|mas de 1 ano) /)) c.tenencia_min = 366;
      if (hay(/ (menos de un ano|corto plazo|menos de 1 ano) /)) c.tenencia_max = 365;
    }

    // cifra
    const ingreso = c.apartado === 'ingresos' || c.apartado === 'no_imponibles' || c.apartado === 'perdidas_robos';
    if (hay(/ (cuant[oa]s|numero de|n[ºo] de|cuantas veces) /) && hay(/ (operaciones|ventas|permutas|comisiones|veces|ingresos|liquidaciones|pagos|filas|movimientos) /)) c.cifra = 'n';
    else if (hay(/ (cantidad|unidades|cuant[oa]s? (btc|eth|monedas|unidades)) /)) c.cifra = 'cantidad';
    else if (!ingreso && hay(/ (valor de venta|importe vendido|vendido|ventas|obtenid[oa]s?|cobrado|pagad[oa]s?|valor) /)) c.cifra = 'valor_venta';
    else if (!ingreso && hay(/ (costes?|adquisicion|invertido|me costo) /) && !c.sin_coste) c.cifra = 'coste';

    // signo (solo si se pide expresamente)
    if (hay(/ (solo |unicamente )?(las )?(ganancias|beneficios) (brut[oa]s|solo)| solo (las )?(ganancias|beneficios|positiv)| con (ganancia|beneficio) | positiv[oa]s /)) c.signo = 'ganancias';
    if (hay(/ perdidas brutas| solo (las )?(perdidas|negativ)| con perdidas? | negativ[oa]s /)) c.signo = 'perdidas';

    // agrupar
    if (hay(/ (por|cada|segun) (moneda|activo|cripto|token|criptomoneda)s? /)) c.agrupar = 'activo';
    else if (hay(/ (por|cada) mes(es)? | mensual(es|mente)? | mes a mes /)) c.agrupar = 'mes';
    else if (hay(/ (por|cada) trimestres? | trimestral /)) c.agrupar = 'trimestre';
    else if (hay(/ (por|cada) (exchange|plataforma|wallet|cartera|billetera|origen)s? /)) c.agrupar = 'exchange';
    else if (hay(/ (por|cada) tipos? /)) c.agrupar = 'tipo';
    else if (hay(/ (por|cada) (categoria|contrapartida)s? /)) c.agrupar = 'categoria';
    else if (hay(/ (por|cada) dias? | diari[oa] /)) c.agrupar = 'dia';

    // top
    let m = t.match(/ (?:top|las?|los?) (\d+) /) || t.match(/ top ?(\d+)/);
    const mejores = hay(/ (mejores|ganadoras?|mayores|mas (ganancia|beneficio|rentables?|ingresos)|que mas (he |ha |han )?(ganado|dado)) /);
    const peores = hay(/ (peores|perdedoras?|menores|mas perdidas?|que mas (he |ha |han )?perdido) /);
    if (m || mejores || peores || hay(/ top /)) {
      c.top = m ? parseInt(m[1], 10) : 5;
      c.orden = peores ? 'menor' : 'mayor';
      if (!c.agrupar) c.agrupar = 'activo';
    } else if (hay(/ (mejor|peor) (mes|trimestre|dia|moneda|exchange) /)) {
      c.top = 1; c.orden = hay(/ peor /) ? 'menor' : 'mayor';
      c.agrupar = hay(/ mes /) ? 'mes' : hay(/ trimestre /) ? 'trimestre' : hay(/ dia /) ? 'dia' : hay(/ exchange /) ? 'exchange' : 'activo';
    }

    // fechas
    MESES.forEach((mes, i) => { if (t.includes(` ${mes} `) && !(mes === 'marzo' && false)) c.mes = String(i + 1).padStart(2, '0'); });
    m = t.match(/ (?:t|q)([1-4]) | ([1-4])t | (primer|segundo|tercer|cuarto) trimestre /);
    if (m) c.trimestre = m[1] ? +m[1] : m[2] ? +m[2] : ['primer', 'segundo', 'tercer', 'cuarto'].indexOf(m[3]) + 1;

    // monedas y exchanges que existen en el informe
    const crudo = texto.replace(/[¿?¡!.,;:()«»"]/g, ' ').split(/\s+/).filter(Boolean);
    const conocidos = op ? new Set([...op.activos_operaciones, ...op.activos_futuros, ...op.activos_ingresos]) : null;
    const activos = [];
    for (const w of crudo) {
      const bajo = sinAcentos(w);
      if (NOMBRES_MONEDA[bajo]) { activos.push(NOMBRES_MONEDA[bajo]); continue; }
      const may = w.toUpperCase();
      const escritoEnMayusculas = w === may && /[A-Z]/.test(w) && w.length >= 2;
      if (NO_MONEDA.has(bajo) && !(escritoEnMayusculas && conocidos && conocidos.has(may) && may !== 'EUR')) continue;
      if (conocidos ? conocidos.has(may) && (escritoEnMayusculas || bajo.length >= 3) : escritoEnMayusculas && /^[A-Z0-9]{2,10}$/.test(w)) activos.push(may);
    }
    if (activos.length) c.activo = activos.length === 1 ? activos[0] : [...new Set(activos)];
    if (op) {
      const exs = [...new Set([...op.exchanges_futuros, ...op.exchanges_ingresos, ...op.exchanges_origen])].sort((a, b) => b.length - a.length);
      const ex = exs.find((e) => e.length >= 3 && t.includes(' ' + sinAcentos(e) + ' '));
      if (ex) c.exchange = ex;
    }
    if (c.apartado === 'total' && (c.activo || c.agrupar || c.categoria || c.mes || c.trimestre)) c.apartado = 'operaciones';
    if (c.activo && conocidos && lista(c.activo).some((a) => !conocidos.has(a))) notas.push(`${lista(c.activo).filter((a) => !conocidos.has(a)).join(', ')} no aparece en este informe.`);
    const n = normalizar(c);
    return { consulta: n, entendido: describir(n), notas };
  }

  // --- Radiografía: datos curiosos y de control -----------------------------------------
  function radiografia(inf) {
    const out = [];
    const add = (titulo, texto, extra) => out.push(Object.assign({ titulo, texto }, extra || {}));
    const R_ = inf.resumen;
    if (!Object.keys(R_).length) return out;
    const b = (q) => buscar(inf, q);
    const signo = (x) => (x >= 0 ? 'ganancia' : 'pérdida');

    add('Resultado total', `${eur(R_['caja.total_gp'])} € (${signo(R_['caja.total_gp'])}): contado ${eur(R_['caja.contado_gp'])} €, futuros ${eur(R_['caja.derivados_gp'])} €.`, { fuente: 'impreso' });
    add('Ingresos', `${eur(R_['ingresos.total'])} € en total` + (() => {
      const g = b({ apartado: 'ingresos', agrupar: 'tipo' }).grupos || [];
      return g.length ? ': ' + g.filter((x) => x.valor).map((x) => `${x.clave} ${eur(x.valor)} €`).join(', ') + '.' : '.';
    })(), { fuente: 'impreso' });

    if (inf.solo_resumen) return out;
    const ops = inf.filas.filter((r) => r.seccion === '1.1.1');
    if (ops.length) {
      const g = b({ apartado: 'operaciones', signo: 'ganancias' }), p = b({ apartado: 'operaciones', signo: 'perdidas' });
      add('Ganancias y pérdidas por separado', `Las operaciones con ganancia suman ${eur(g.valor)} € (${g.n}) y las que dan pérdida ${eur(p.valor)} € (${p.n}).`, { fuente: 'suma_filas' });
      const pm = b({ apartado: 'operaciones', agrupar: 'activo' }).grupos;
      const top = pm.slice(0, 3).filter((x) => x.valor > 0), bot = pm.slice(-3).reverse().filter((x) => x.valor < 0);
      if (top.length) add('Monedas con más ganancia', top.map((x) => `${x.clave} ${eur(x.valor)} €`).join(', ') + '.', { fuente: 'suma_impresos' });
      if (bot.length) add('Monedas con más pérdida', bot.map((x) => `${x.clave} ${eur(x.valor)} €`).join(', ') + '.', { fuente: 'suma_impresos' });
      add('Monedas distintas', `${pm.length} monedas con alguna salida en el año.`);
      const total = R_['contado.gp'];
      if (pm.length && Math.abs(total) > 0.005) {
        const mayor = pm.slice().sort((x, y) => Math.abs(y.valor) - Math.abs(x.valor))[0];
        add('Concentración', `${mayor.clave} es la moneda que más pesa: ${eur(mayor.valor)} € sobre un resultado al contado de ${eur(total)} €.`);
      }
      const meses = b({ apartado: 'operaciones', agrupar: 'mes' }).grupos;
      if (meses.length > 1) {
        const ord = meses.slice().sort((x, y) => y.valor - x.valor);
        add('Mejor y peor mes (contado)', `Mejor: ${ord[0].clave} con ${eur(ord[0].valor)} €. Peor: ${ord[ord.length - 1].clave} con ${eur(ord[ord.length - 1].valor)} €.`, { fuente: 'suma_filas' });
      }
      const ventas = ops.filter((r) => r.grupo === 'venta');
      const com = ops.filter((r) => r.grupo === 'comision');
      add('Actividad', `${ventas.length} ventas y permutas, ${com.length} comisiones pagadas en cripto y ${ops.length - ventas.length - com.length} salidas de otro tipo.`);
      if (com.length) add('Comisiones pagadas en cripto', `${eur(suma(com.map((r) => r.ingresos)))} € de valor, que dejan un resultado de ${eur(suma(com.map((r) => r.resultado)))} €.`, { fuente: 'suma_filas' });
      if (ventas.length) {
        const mejor = ventas.reduce((a, r) => (r.resultado > a.resultado ? r : a)), peor = ventas.reduce((a, r) => (r.resultado < a.resultado ? r : a));
        add('La mejor y la peor operación', `Mejor: ${mejor.activo} el ${mejor.fecha}, ${eur(mejor.resultado)} € (pág. ${mejor.pagina}). Peor: ${peor.activo} el ${peor.fecha}, ${eur(peor.resultado)} € (pág. ${peor.pagina}).`);
        const conFecha = ventas.filter((r) => diasTenencia(r) !== null);
        if (conFecha.length) {
          const largo = conFecha.filter((r) => diasTenencia(r) > 365);
          const vt = suma(conFecha.map((r) => r.ingresos)), vl = suma(largo.map((r) => r.ingresos));
          add('Tenencia', `El ${vt ? Math.round((vl / vt) * 100) : 0} % del valor vendido (${eur(vl)} €) llevaba más de un año en cartera, contando desde el lote más antiguo de cada venta.`, { fuente: 'suma_filas' });
        }
        const dias = {};
        for (const r of ops) dias[r.fecha] = (dias[r.fecha] || 0) + 1;
        const d = Object.entries(dias).sort((x, y) => y[1] - x[1])[0];
        add('Día con más movimiento', `${d[0]}, con ${d[1]} salidas.`);
      }
      const est = concepto(inf, 'control.estables');
      if (Math.abs(est.valor) > 0.005) add('Stablecoins', `${eur(est.valor)} € del resultado vienen de stablecoins (diferencias de cambio al gastarlas o cambiarlas).`, { fuente: 'suma_impresos' });
      const sc = ops.filter((r) => !r.fecha_adq);
      if (sc.length) add('Control: ventas sin fecha de adquisición', `${sc.length} filas con coste 0, por ${eur(suma(sc.map((r) => r.ingresos)))} € de valor de venta (${[...new Set(sc.map((r) => r.activo))].slice(0, 8).join(', ')}${new Set(sc.map((r) => r.activo)).size > 8 ? '…' : ''}).`, { control: true, fuente: 'suma_filas' });
    }
    const fut = inf.filas.filter((r) => r.seccion === '1.3');
    if (fut.length) {
      const ex = b({ apartado: 'futuros', agrupar: 'exchange' }).grupos;
      add('Futuros por exchange', ex.map((x) => `${x.clave} ${eur(x.valor)} €`).join(', ') + '.', { fuente: 'suma_impresos' });
      const gan = fut.filter((r) => r.resultado > 0).length;
      add('Futuros: acierto', `${gan} liquidaciones con beneficio de ${fut.length} (${Math.round((gan / fut.length) * 100)} %).`);
    }
    const ing = inf.filas.filter((r) => r.seccion === '2');
    if (ing.length) {
      const pm = b({ apartado: 'ingresos', agrupar: 'activo', top: 3 }).grupos.filter((x) => x.valor > 0);
      if (pm.length) add('Ingresos: en qué monedas', pm.map((x) => `${x.clave} ${eur(x.valor)} €`).join(', ') + '.', { fuente: 'suma_filas' });
      const pe = b({ apartado: 'ingresos', agrupar: 'exchange', top: 3 }).grupos.filter((x) => x.valor > 0);
      if (pe.length) add('Ingresos: dónde', pe.map((x) => `${x.clave} ${eur(x.valor)} €`).join(', ') + '.', { fuente: 'suma_filas' });
      add('Ingresos: frecuencia', `${ing.length} ingresos en ${new Set(ing.map((r) => r.fecha)).size} días distintos.`);
    }
    for (const a of inf.avisos) add('Control: aviso del lector', a, { control: true });
    return out;
  }

  // --- Frases para el cliente ------------------------------------------------------
  const TXT = {
    es: {
      balance: (e) => `Este es tu balance de ${e}:`,
      gp: (v, que) => `Has ${v >= 0 ? 'ganado' : 'perdido'} ${eur(Math.abs(v))} € ${que}.`,
      ing: (partes) => `Has ingresado ${partes}.`,
      y: ' y ',
      que: { 'total.resultado': 'con tus operaciones de cripto', 'op.resultado': 'con tus compras y ventas de cripto', 'fut.resultado': 'con futuros y derivados', 'op.a_fiat': 'vendiendo cripto por euros', 'op.a_cripto': 'cambiando unas criptos por otras' },
      en: { 'ing.staking': 'en staking', 'ing.airdrops': 'en airdrops', 'ing.liquidez': 'en liquidity pools', 'ing.intereses': 'en intereses', 'ing.lending': 'en lending', 'ing.bonus': 'en recompensas y bonus', 'ing.total': 'en total', 'ing.ingresos': 'en otros ingresos', 'ing.otros': 'en otros conceptos', 'ing.prestamos': 'en préstamos', 'ing.mineria': 'en minería' },
    },
    en: {
      balance: (e) => `This is your ${e} balance:`,
      gp: (v, que) => `You ${v >= 0 ? 'made' : 'lost'} €${eurEn(Math.abs(v))} ${que}.`,
      ing: (partes) => `You earned ${partes}.`,
      y: ' and ',
      que: { 'total.resultado': 'on your crypto activity', 'op.resultado': 'buying and selling crypto', 'fut.resultado': 'on futures and derivatives', 'op.a_fiat': 'selling crypto for euros', 'op.a_cripto': 'swapping one crypto for another' },
      en: { 'ing.staking': 'from staking', 'ing.airdrops': 'from airdrops', 'ing.liquidez': 'from liquidity pools', 'ing.intereses': 'in interest', 'ing.lending': 'from lending', 'ing.bonus': 'in rewards and bonuses', 'ing.total': 'in total', 'ing.ingresos': 'in other income', 'ing.otros': 'from other sources', 'ing.prestamos': 'from loans', 'ing.mineria': 'from mining' },
    },
  };
  function eurEn(x) { return x.toFixed(2).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }

  /** Frases para el cliente a partir de una lista de conceptos (los de importe 0 no salen). */
  function frases(inf, ids, idioma) {
    const T = TXT[idioma === 'en' ? 'en' : 'es'];
    const out = [T.balance(inf.ejercicio)];
    const ing = [];
    for (const id of ids) {
      const base = id.split(':')[0];
      const r = concepto(inf, id);
      if (r.grupos || r.unidad !== 'EUR' || !r.valor) continue;
      if (T.en[base]) ing.push(idioma === 'en' ? `€${eurEn(r.valor)} ${T.en[base]}` : `${eur(r.valor)} € ${T.en[base]}`);
      else if (T.que[base]) out.push(T.gp(r.valor, T.que[base]));
      else if (base.startsWith('moneda.')) out.push(T.gp(r.valor, idioma === 'en' ? `with ${id.split(':')[1]}` : `con ${id.split(':')[1]}`));
      else out.push(`${r.nombre}: ${eur(r.valor)} €.`);
    }
    if (ing.length) out.push(T.ing(ing.length > 1 ? ing.slice(0, -1).join(', ') + T.y + ing[ing.length - 1] : ing[0]));
    return out;
  }

  // --- Lo que ve el cliente en su área: dos cifras -----------------------------------------
  /**
   * Resumen para el cliente (decisión de Vikn, 29/11/2026):
   *   resultado = total de ganancias y pérdidas del resumen (recuadro 1 del PDF)
   *   ingresos  = suma de ingresos generales (recuadro 2), y cuánto de eso es staking
   * Todas las cifras están impresas en el PDF; «origen» dice en qué página.
   */
  function resumenCliente(inf, idioma) {
    const R_ = inf.resumen, P_ = inf.resumen_pagina || {};
    if (!('caja.total_gp' in R_)) return { ok: false, avisos: inf.avisos.slice(), frases: [] };
    const resultado = R_['caja.total_gp'], ingresos = R_['ingresos.total'], staking = R_['ingresos.staking'];
    const en = idioma === 'en';
    const d = (v) => (en ? '€' + eurEn(Math.abs(v)) : eur(Math.abs(v)) + ' €');
    const frases = [];
    if (resultado > 0) frases.push(en ? `In ${inf.ejercicio} you made ${d(resultado)} on your trades.` : `En el ejercicio ${inf.ejercicio} ganaste ${d(resultado)} con tus operaciones.`);
    else if (resultado < 0) frases.push(en ? `In ${inf.ejercicio} you lost ${d(resultado)} on your trades.` : `En el ejercicio ${inf.ejercicio} perdiste ${d(resultado)} con tus operaciones.`);
    else frases.push(en ? `In ${inf.ejercicio} your trades came out even.` : `En ${inf.ejercicio} tus operaciones no han dado ni ganancia ni pérdida.`);
    if (ingresos > 0) {
      const cola = staking > 0 && staking < ingresos ? (en ? `, of which ${d(staking)} came from staking` : `, de los cuales ${d(staking)} son de staking`) : staking > 0 ? (en ? ', all of it from staking' : ', todo de staking') : '';
      frases.push(en ? `In the ${inf.ejercicio} tax year you received crypto worth ${d(ingresos)}${cola}.` : `En el ejercicio ${inf.ejercicio} ingresaste criptos por valor de ${d(ingresos)}${cola}.`);
    }
    return {
      ok: true, ejercicio: inf.ejercicio, resultado, ingresos, staking, frases,
      origen: { resultado: { pagina: P_['caja.total_gp'], linea: 'Recuadro 1, total de ganancias y pérdidas' }, ingresos: { pagina: P_['ingresos.total'], linea: 'Suma de ingresos generales' }, staking: { pagina: P_['ingresos.staking'], linea: 'Suma de recompensas de staking' } },
      avisos: inf.avisos.slice(),
    };
  }

  // --- Formato de Acros (entregas.resumen) --------------------------------------------
  const MAPA_ACROS_PROVISIONAL = {
    compraventas: 'op.resultado', staking: 'ing.staking', airdrops: 'ing.airdrops', liquidez: 'ing.liquidez',
    otros: [['futuros y derivados', 'fut.resultado'], ['intereses', 'ing.intereses'], ['recompensas y bonus', 'ing.bonus'], ['otros ingresos', 'ing.ingresos']],
  };
  /** Devuelve { resumen, origen, avisos } con el formato que acepta el servidor de Acros. Importes a 0 -> null (su línea no sale). */
  function resumenAcros(inf, mapa) {
    mapa = mapa || MAPA_ACROS_PROVISIONAL;
    const origen = {};
    const v = (id, campo) => {
      const r = concepto(inf, id);
      origen[campo] = { concepto: id, fuente: r.fuente, donde: r.donde, paginas: r.paginas };
      return r.valor ? r.valor : null;
    };
    const anio = { ejercicio: inf.ejercicio };
    for (const k of ['compraventas', 'staking', 'airdrops', 'liquidez']) anio[k] = mapa[k] ? v(mapa[k], k) : null;
    anio.otros = (mapa.otros || []).map(([nombre, id]) => ({ concepto: String(nombre).slice(0, 60), importe: v(id, `otros.${nombre}`) })).filter((o) => o.importe !== null).slice(0, 10);
    return { resumen: { tipo: 'pyg', anios: [anio] }, origen, avisos: inf.avisos.slice(), ejercicio: inf.ejercicio, plantilla: inf.version === 'antigua' ? 'antigua' : inf.idioma === 'en' ? 'inglés' : 'castellano' };
  }
  /** Junta varios informes (un PDF por año) en un único resumen de Acros. */
  function resumenAcrosVarios(informes, mapa) {
    const partes = informes.map((i) => resumenAcros(i, mapa));
    const anios = partes.map((p) => p.resumen.anios[0]).sort((a, b) => a.ejercicio - b.ejercicio).slice(0, 30);
    return { resumen: { tipo: 'pyg', anios }, origen: Object.fromEntries(partes.map((p) => [p.ejercicio, p.origen])), avisos: partes.flatMap((p) => p.avisos.map((a) => `${p.ejercicio}: ${a}`)) };
  }

  // --- Comparar dos ejercicios ----------------------------------------------------------
  function comparar(a, b, ids) {
    ids = ids || CATALOGO.filter((c) => !c.params && c.consulta && !c.consulta.agrupar).map((c) => c.id);
    return ids.map((id) => {
      const ra = concepto(a, id), rb = concepto(b, id);
      return { id, nombre: ra.nombre, unidad: ra.unidad, a: ra.valor, b: rb.valor, diferencia: ra.unidad === 'EUR' ? suma([rb.valor || 0, -(ra.valor || 0)]) : (rb.valor || 0) - (ra.valor || 0) };
    }).filter((x) => x.a || x.b);
  }

  /** Calcula un perfil entero (lista de ids) de una vez. */
  function calcularPerfil(inf, ids) {
    return ids.map((id) => { try { return concepto(inf, id); } catch (e) { return { id, error: e.message }; } });
  }

  return { resumenCliente, negritas, filasRenta, destinosRenta, DESTINOS_RENTA, buscar, filas, describir, opciones, normalizar, CATALOGO, concepto, calcularPerfil, interpretar, radiografia, frases, resumenAcros, resumenAcrosVarios, MAPA_ACROS_PROVISIONAL, comparar, eur, NOMBRE_APARTADO, diasTenencia };
});
