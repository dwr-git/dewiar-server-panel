/* Настройки → Адрес панели: по вписанному имени показывает точную запись для регистратора и проверяет, видна ли она. */
(function () {
  var box = document.getElementById('pd-guide'), input = document.getElementById('pd-name');
  if (!box || !input) return;
  var host = document.getElementById('pd-host'), ip = document.getElementById('pd-ip'), note = document.getElementById('pd-note'), state = document.getElementById('pd-state');
  var note0 = note.textContent, ip0 = ip.textContent, timer = null, again = null, seq = 0;
  function set(kind, text) { state.setAttribute('data-state', kind); state.textContent = text; }
  function show(d) {
    if (!d || !d.domain) { host.textContent = 'panel'; ip.textContent = ip0; note.textContent = note0; set('', 'Впишите имя в поле выше: панель проверит запись и будет повторять проверку сама.'); return; }
    if (d.state === 'bad') { set('bad', 'Имя записано с ошибкой. Пример: panel.example.com'); return; }
    host.textContent = d.name || 'panel';
    ip.textContent = d.public_ip || ip0;
    var n = 'Запись создаётся в зоне ' + d.zone + '. В некоторых кабинетах имя пишут целиком: ' + d.domain + '.';
    if (d.zone_same) n += ' У ' + d.zone + ' уже стоит A-запись на этот же адрес: новая отличается только именем.';
    note.textContent = n;
    var aaaa = d.aaaa && d.aaaa.length ? ' У имени есть ещё запись AAAA (IPv6): если она ведёт не на этот сервер, удалите её, иначе сертификат может не выдаться.' : '';
    if (d.state === 'taken') set('bad', 'Имя ' + d.domain + ' уже занято сайтом на этом сервере. Для панели нужно отдельное имя, например panel.' + d.domain + '.');
    else if (d.state === 'none') set('wait', 'Запись ' + d.domain + ' пока не видна. После создания она появляется за 5–30 минут. Проверка повторяется сама раз в 20 секунд.');
    else if (d.state === 'ok') set('ok', 'Запись видна и указывает на этот сервер (' + d.public_ip + '). Можно подключать.' + aaaa);
    else if (d.state === 'private') set('bad', 'Запись указывает на адрес внутри домашней сети (' + d.ips.join(', ') + '). Сертификат для такого адреса получить нельзя: в значении нужен внешний адрес' + (d.public_ip ? ' ' + d.public_ip : '') + '.');
    else if (d.state === 'other') set('bad', 'Запись указывает на ' + d.ips.join(', ') + ', а этот сервер виден в интернете как ' + d.public_ip + '. Исправьте значение записи. Если домен идёт через Cloudflare или другой прокси, отключите прокси для этого имени на время подключения.');
    else set('wait', 'Запись видна: ' + d.ips.join(', ') + '. Свой внешний адрес панель определить не смогла, поэтому сравнить их не может. Если это адрес вашего сервера, подключайте.' + aaaa);
  }
  function check() {
    var v = input.value.trim().toLowerCase(), my = ++seq;
    clearTimeout(again);
    if (!v) { show(null); return; }
    fetch(box.getAttribute('data-url') + encodeURIComponent(v), { credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (my !== seq) return;
        show(d);
        if (d.state === 'none' && !document.hidden) again = setTimeout(check, 20000);
      })
      .catch(function () { if (my === seq) set('wait', 'Проверить запись сейчас не удалось. Панель повторит попытку.'); });
  }
  input.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(check, 500); });
  document.addEventListener('visibilitychange', function () { if (!document.hidden && state.getAttribute('data-state') === 'wait') check(); });
  if (input.value) check();
})();
