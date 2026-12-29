/* Безопасность → Страж: состояние и список отчётов обновляются сами, раз в 20 секунд, без перезагрузки страницы. */
(function () {
  var box = document.getElementById('guard-live');
  if (!box) return;
  var url = box.getAttribute('data-url');
  function tick() {
    if (document.hidden || document.querySelector('dialog[open]')) return;
    fetch(url, { credentials: 'same-origin', headers: { 'X-Requested-With': 'fetch' } })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (html) { if (html && html.indexOf('guard-hero') > 0 && html !== box.innerHTML) box.innerHTML = html; })
      .catch(function () {});
  }
  setInterval(tick, 20000);
})();
