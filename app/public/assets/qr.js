/* QR-код для настройки двухфакторного входа. Строится в браузере, наружу ничего не отправляется.
   Намеренно узкий: версия 5 (37×37), уровень исправления L, байтовый режим, маска 0 — до 106 байт, этого хватает
   для ссылки otpauth. Длиннее — код не рисуется, остаётся ввод ключа вручную. */
(function () {
  'use strict';
  var N = 37, DATA = 108, EC = 26;

  function bytesOf(s) { return Array.prototype.slice.call(new TextEncoder().encode(s)); }

  // Поле GF(256) с многочленом 0x11D и коды Рида — Соломона
  var EXP = [], LOG = [];
  (function () { var x = 1; for (var i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 256) x ^= 0x11D; } for (i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
  function mul(a, b) { return a && b ? EXP[LOG[a] + LOG[b]] : 0; }
  function rs(data, n) {
    var gen = [1], i, j;
    for (i = 0; i < n; i++) { var next = new Array(gen.length + 1).fill(0); for (j = 0; j < gen.length; j++) { next[j] ^= gen[j]; next[j + 1] ^= mul(gen[j], EXP[i]); } gen = next; }
    var rem = new Array(n).fill(0);
    data.forEach(function (d) { var f = d ^ rem.shift(); rem.push(0); for (j = 0; j < n; j++) rem[j] ^= mul(gen[j + 1], f); });
    return rem;
  }

  function codewords(text) {
    var b = bytesOf(text);
    if (b.length > DATA - 2) return null;
    var bits = [];
    function put(v, n) { for (var i = n - 1; i >= 0; i--) bits.push((v >> i) & 1); }
    put(4, 4); put(b.length, 8); b.forEach(function (x) { put(x, 8); });
    put(0, Math.min(4, DATA * 8 - bits.length));
    while (bits.length % 8) bits.push(0);
    var out = [];
    for (var i = 0; i < bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8).join(''), 2));
    for (var pad = 0; out.length < DATA; pad++) out.push(pad % 2 ? 0x11 : 0xEC);
    return out.concat(rs(out, EC));
  }

  function matrix(text) {
    var cw = codewords(text);
    if (!cw) return null;
    var m = [], fixed = [], r, c, i;
    for (r = 0; r < N; r++) { m.push(new Array(N).fill(0)); fixed.push(new Array(N).fill(false)); }
    function set(r, c, v) { m[r][c] = v ? 1 : 0; fixed[r][c] = true; }
    function finder(r0, c0) {
      for (var dr = -1; dr <= 7; dr++) for (var dc = -1; dc <= 7; dc++) {
        var rr = r0 + dr, cc = c0 + dc;
        if (rr < 0 || cc < 0 || rr >= N || cc >= N) continue;
        var ring = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        set(rr, cc, ring <= 1 || ring === 3);
      }
    }
    finder(0, 0); finder(0, N - 7); finder(N - 7, 0);
    for (i = 8; i < N - 8; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    for (r = -2; r <= 2; r++) for (c = -2; c <= 2; c++) set(30 + r, 30 + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
    set(N - 8, 8, 1);
    // Сведения о формате: уровень L, маска 0 — готовая 15-битная строка 111011111000100
    var fmt = [1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0];
    var a = [[8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]];
    var b = [[N - 1, 8], [N - 2, 8], [N - 3, 8], [N - 4, 8], [N - 5, 8], [N - 6, 8], [N - 7, 8], [8, N - 8], [8, N - 7], [8, N - 6], [8, N - 5], [8, N - 4], [8, N - 3], [8, N - 2], [8, N - 1]];
    for (i = 0; i < 15; i++) { set(a[i][0], a[i][1], fmt[i]); set(b[i][0], b[i][1], fmt[i]); }
    // Данные: змейкой снизу вверх парами столбцов, столбец 6 пропускается
    var bit = 0, total = cw.length * 8, up = true;
    for (c = N - 1; c > 0; c -= 2) {
      if (c === 6) c--;
      for (i = 0; i < N; i++) {
        r = up ? N - 1 - i : i;
        for (var k = 0; k < 2; k++) {
          var cc = c - k;
          if (fixed[r][cc]) continue;
          var v = bit < total ? (cw[bit >> 3] >> (7 - (bit & 7))) & 1 : 0;
          bit++;
          m[r][cc] = v ^ ((r + cc) % 2 === 0 ? 1 : 0);
        }
      }
      up = !up;
    }
    return m;
  }

  function svg(m, px) {
    var q = 4, size = (N + q * 2), d = '';
    for (var r = 0; r < N; r++) for (var c = 0; c < N; c++) if (m[r][c]) d += 'M' + (c + q) + ' ' + (r + q) + 'h1v1h-1z';
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + size + ' ' + size + '" width="' + px + '" height="' + px + '" shape-rendering="crispEdges" role="img" aria-label="QR-код для приложения с кодами">'
      + '<rect width="' + size + '" height="' + size + '" fill="#fff"/><path d="' + d + '" fill="#000"/></svg>';
  }

  if (typeof module !== 'undefined' && module.exports) { module.exports = { matrix: matrix }; return; }
  Array.prototype.forEach.call(document.querySelectorAll('[data-qr]'), function (el) {
    var m = matrix(el.getAttribute('data-qr'));
    if (m) { el.innerHTML = svg(m, 204); el.hidden = false; }
  });
})();
