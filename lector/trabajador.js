// Lee un PDF en un hilo aparte (worker_threads): pdf.js trabaja en el hilo que lo llama y, en el principal, pararía el
// servidor mientras lee (un informe de 849 páginas tarda unos 6 s). Devuelve solo lo que Acros guarda de ese informe:
// nada de sus filas. No guarda nada: el hilo se cierra al terminar.
const { parentPort, workerData } = require('worker_threads');
const { leerInforme } = require('./lector_cointracking.js');
const B = require('./buscador_cointracking.js');
(async () => {
  const t = Date.now();
  try {
    let inf;
    if (workerData.ejemplo) {   // solo en las pruebas de Acros: el informe inventado de Acros 11, con la forma exacta que da el lector
      const w = {}; new Function('window', require('fs').readFileSync(require('path').join(__dirname, 'ejemplo.js'), 'utf8'))(w);
      inf = w.EJEMPLO_CT; inf.comprobaciones = require('./lector_cointracking.js').comprobar(inf);
    } else inf = await leerInforme(new Uint8Array(workerData.datos), { nombre: workerData.nombre });
    if (!inf.es_informe_cointracking) {
      parentPort.postMessage({ ok: true, es_ct: false, paginas: inf.paginas || null, ms: Date.now() - t });
      return;
    }
    const rc = B.resumenCliente(inf, 'es'), comp = Array.isArray(inf.comprobaciones) ? inf.comprobaciones : [];
    const num = v => (typeof v === 'number' && isFinite(v) ? Math.round(v * 100) / 100 : null);
    parentPort.postMessage({
      ok: true, es_ct: true, paginas: inf.paginas, ejercicio: inf.ejercicio, idioma: inf.idioma, version: inf.version,
      resumen_ok: !!rc.ok, resultado: rc.ok ? num(rc.resultado) : null, ingresos: rc.ok ? num(rc.ingresos) || 0 : null, staking: rc.ok ? num(rc.staking) || 0 : null,
      avisos: (inf.avisos || []).map(String).slice(0, 12),
      comprobaciones: { total: comp.length, bien: comp.filter(c => c.ok).length, revisar: comp.filter(c => !c.ok).map(c => String(c.comprobacion)).slice(0, 10) },
      ms: Date.now() - t,
    });
  } catch (e) {
    parentPort.postMessage({ ok: false, error: String((e && e.message) || e).slice(0, 300), ms: Date.now() - t });
  }
})();
