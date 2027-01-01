/* Сертификаты: плашка «Ждёт вашего шага». Сама проверяет, видны ли в DNS выданные TXT-записи. */
(function () {
  var items = document.querySelectorAll('.ssl-wait-item');
  if (!items.length) return;
  Array.prototype.forEach.call(items, function (box) {
    var state = box.querySelector('.pd-state'), go = box.querySelector('[data-action="ssl_dns_finish"]'), timer = null;
    function set(kind, text) { state.setAttribute('data-state', kind); state.textContent = text; }
    function check() {
      clearTimeout(timer);
      fetch(box.getAttribute('data-url'), { credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (!d || !d.pending) { set('', 'Задание уже закрыто. Обновите страницу.'); return; }
          if (d.seen >= d.total) {
            set('ok', 'Записи видны в DNS (' + d.seen + ' из ' + d.total + '). Нажмите «Записи добавлены — выпустить».');
            if (go) go.classList.add('pulse');
            return;
          }
          set('wait', 'Записи пока не видны в DNS: ' + d.seen + ' из ' + d.total + '. После сохранения у регистратора они появляются за 5–30 минут. Проверка повторяется сама раз в 20 секунд, страницу можно не обновлять.');
          if (!document.hidden) timer = setTimeout(check, 20000);
        })
        .catch(function () { set('wait', 'Проверить записи сейчас не удалось. Панель повторит попытку.'); timer = setTimeout(check, 30000); });
    }
    document.addEventListener('visibilitychange', function () { if (!document.hidden && state.getAttribute('data-state') === 'wait') check(); });
    check();
  });
})();
