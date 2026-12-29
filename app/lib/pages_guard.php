<?php
/**
 * Безопасность → Страж: сам замечает атаку, сам временно закрывает нарушителей, сообщает и ведёт отчёты.
 * Решения принимает помощник с правами root (helper_guard.php) по счётчикам из журналов; эта страница — пульт и отчёты.
 */

const GUARD_MODES = [
    'off' => ['Выключен', 'Страж не смотрит за сайтами. «Экран» работает как раньше: блокируете вы сами.'],
    'watch' => ['Только сообщать', 'Замечает атаку, пишет в Telegram о начале и конце, ведёт отчёты. Никого не блокирует.'],
    'block' => ['Сообщать и блокировать', 'Ещё и сам закрывает нарушителей: только отдельные адреса с уликами, только на время.'],
];
const GUARD_RESULTS = ['beaten' => ['Отбита', 'ok'], 'partly' => ['Закончилась', 'warn'], 'watched' => ['Закончилась', 'none'], '' => ['Идёт сейчас', 'bad']];

function guard_dur(int $sec): string
{
    $m = max(1, (int) round($sec / 60));
    return $m < 60 ? "$m мин" : intdiv($m, 60) . ' ч ' . ($m % 60) . ' мин';
}

function guard_n(int $n, string $one, string $few, string $many): string
{
    $m = $n % 100;
    $d = $n % 10;
    return $n . ' ' . ($m >= 11 && $m <= 14 ? $many : ($d === 1 ? $one : ($d >= 2 && $d <= 4 ? $few : $many)));
}

/** Живая часть страницы: состояние, блокировки и отчёты. Её же отдельно забирает guard.js для обновления. */
function guard_live(array $g, string $open): string
{
    $now = (int) $g['now'];
    $mode = (string) $g['mode'];
    $state = $mode === 'off' ? ['off', 'Страж выключен', 'Сайты никто не караулит: атаку увидит только тот, кто откроет «Экран».']
        : (!empty($g['attack']) ? ['bad', 'Идёт атака', $mode === 'block' ? 'Страж закрывает нарушителей. Подробности в отчёте ниже.' : 'Страж наблюдает и сообщит, когда она закончится. Блокировать можно на «Экране».']
            : ['ok', 'Спокойно', 'Нарушителей не видно.']);
    $h = '<section class="panel guard-hero guard-' . $state[0] . '"><div class="guard-orb" aria-hidden="true"></div><div class="guard-now"><h2>' . e($state[1]) . '</h2><p>' . e($state[2]) . '</p>';
    if ($mode !== 'off') {
        $h .= '<p class="muted">' . (!empty($g['alive']) ? 'Смотрит на журналы каждые 30 секунд. Последняя проверка: ' . ($now - (int) $g['tick'] < 5 ? 'только что' : max(0, $now - (int) $g['tick']) . ' с назад') . '.'
            : 'Проверки ещё не начались или остановились: они запускаются таймером панели раз в 5 минут. Если так остаётся дольше 10 минут, напишите разработчику.') . '</p>';
        if ($mode === 'block' && empty($g['can_block'])) {
            $h .= '<p class="alert">Закрывать нарушителей страж сейчас не может. ' . e((string) $g['how']) . '</p>';
        }
        if (empty($g['telegram'])) {
            $h .= '<p class="guard-hint">Telegram не подключён: о начале и конце атаки страж не сообщит, отчёты будут только здесь. <a href="?p=alerts">Подключить оповещения</a></p>';
        }
    }
    $h .= '</div></section>';

    if ($g['blocks']) {
        $h .= '<section class="panel"><h2>Сейчас закрыты стражем <span class="badge">' . count($g['blocks']) . '</span></h2><div class="rm-list">';
        foreach ($g['blocks'] as $b) {
            $h .= '<div class="rm-item"><div class="rm-who"><b class="mono">' . e((string) $b['target']) . '</b></div><div class="rm-meta"><span>закрыт в ' . date('H:i', (int) $b['at']) . ', откроется сам в ' . date('H:i', (int) $b['until']) . '</span></div><div class="rm-acts">'
                . action_btn('', 'screen_unblock', (string) $b['target'], 'Разблокировать', 'Разблокировать ' . $b['target'], 'Адрес снова сможет обращаться к сайтам. Если он продолжит атаку, страж закроет его снова.', '?p=security&t=guard') . '</div></div>';
        }
        $h .= '</div></section>';
    }

    $h .= '<section class="panel"><h2>Отчёты об атаках</h2>';
    if (!$g['episodes']) {
        $h .= '<p class="muted">' . ($mode === 'off' ? 'Отчётов нет. Они появятся, когда страж будет включён и увидит первую атаку.' : 'Пока ни одной атаки. Когда страж что-то заметит, отчёт появится здесь.') . '</p>';
    }
    foreach ($g['episodes'] as $e) {
        $res = GUARD_RESULTS[(string) $e['result']] ?? GUARD_RESULTS['watched'];
        $end = (int) $e['end'] ?: $now;
        $h .= '<a class="guard-ep' . ((string) $e['id'] === $open ? ' on' : '') . ((string) $e['result'] === '' ? ' live' : '') . '" href="?p=security&amp;t=guard&amp;e=' . e((string) $e['id']) . '#report">'
            . '<span class="badge ' . $res[1] . '">' . e($res[0]) . '</span><span class="guard-ep-when"><b>' . date('d.m.Y H:i', (int) $e['start']) . '</b><small>' . guard_dur($end - (int) $e['start']) . '</small></span>'
            . '<span class="guard-ep-what"><b>' . e(implode(', ', (array) $e['sites']) ?: 'сайты сервера') . '</b><small>' . e((string) $e['kinds']) . '</small></span>'
            . '<span class="guard-ep-n"><b>' . (int) $e['blocked'] . ' из ' . (int) $e['sources'] . '</b><small>закрыто</small></span></a>';
    }
    return $h . '</section>';
}

/** Отчёт об одной атаке: итог, лента событий, источники. */
function guard_episode(array $e, int $now): string
{
    $res = GUARD_RESULTS[(string) $e['result']] ?? GUARD_RESULTS['watched'];
    $end = (int) $e['end'] ?: $now;
    $total = count((array) $e['sources']);
    $blocked = count(array_filter((array) $e['sources'], function ($s) {
        return !empty($s['blocked_at']);
    }));
    $sum = ((string) $e['result'] === '' ? 'Атака началась в ' . date('H:i', (int) $e['start']) . ' и ещё идёт.' : 'Атака началась ' . date('d.m.Y в H:i', (int) $e['start']) . ' и длилась ' . guard_dur($end - (int) $e['start']) . '.')
        . ' Цель: ' . (implode(', ', array_map('strval', array_keys((array) $e['sites']))) ?: 'сайты сервера') . '. ' . mb_strtoupper(mb_substr((string) $e['kinds'], 0, 1)) . mb_substr((string) $e['kinds'], 1) . '. '
        . ((string) $e['mode'] === 'block' ? 'Страж закрыл ' . guard_n($blocked, 'адрес', 'адреса', 'адресов') . ' из ' . $total . '.' : 'Страж был в режиме «только сообщать» и никого не закрывал.')
        . (!empty($e['down']) ? ' Во время атаки не отвечали: ' . implode(', ', array_map(function ($d, $t) {
            return "$d (с $t)";
        }, array_keys((array) $e['down']), (array) $e['down'])) . '.' : ((string) $e['result'] !== '' ? ' Сайты всё это время отвечали.' : ''));
    $h = '<section class="panel" id="report"><h2>Отчёт <span class="badge ' . $res[1] . '">' . e($res[0]) . '</span></h2><p class="inc-sum">' . e($sum) . '</p><ol class="inc-line">';
    $cls = ['start' => 'bad', 'block' => 'act', 'skip' => '', 'cap' => 'bad', 'end' => 'ok'];
    foreach ((array) $e['events'] as $ev) {
        $h .= '<li class="' . ($cls[(string) $ev[1]] ?? '') . '"><time>' . date('H:i:s', (int) $ev[0]) . '</time><span>' . e((string) $ev[2]) . '</span></li>';
    }
    $h .= '</ol><h3>Источники</h3><div class="scroll-x"><table class="guard-src"><thead><tr><th>Адрес</th><th>Что делал</th><th>Запросов</th><th>Отказов</th><th>Сайты</th><th>Что сделал страж</th></tr></thead><tbody>';
    $kinds = ['brute' => 'подбор пароля', 'scan' => 'поиск уязвимостей', 'flood' => 'шквал запросов'];
    $ask = '';
    foreach ((array) $e['sources'] as $ip => $s) {
        $did = !empty($s['blocked_at']) ? 'закрыт в ' . date('H:i', (int) $s['blocked_at']) . (!empty($s['still']) ? ', до ' . date('H:i', (int) $s['still']) : ', уже открыт')
            : ((string) ($s['skip'] ?? '') !== '' ? 'не закрыт: ' . (string) $s['skip'] : 'не закрыт');
        $h .= '<tr><td class="mono">' . e((string) $ip) . ((string) ($s['cc'] ?? '') !== '' ? ' <span class="muted">' . e((string) $s['cc']) . '</span>' : '') . '</td><td>' . e($kinds[(string) $s['label']] ?? (string) $s['label'])
            . '</td><td>' . (int) ($s['hits'] ?? 0) . '</td><td>' . ((int) ($s['e4'] ?? 0) + (int) ($s['e5'] ?? 0)) . '</td><td>' . e(implode(', ', (array) ($s['sites'] ?? []))) . '</td><td>' . e($did)
            . (!empty($s['still']) ? ' ' . action_btn('small', 'screen_unblock', (string) $ip, 'Разблокировать', 'Разблокировать ' . $ip, 'Адрес снова сможет обращаться к сайтам.', '?p=security&t=guard&e=' . (string) $e['id']) : '') . '</td></tr>';
        if (substr_count($ask, "\n") < 25) {
            $ask .= "- $ip " . (string) ($s['cc'] ?? '') . ': ' . ($kinds[(string) $s['label']] ?? '') . ', запросов ' . (int) ($s['hits'] ?? 0) . ', отказов ' . (int) ($s['e4'] ?? 0) . ', ' . $did . "\n";
        }
    }
    $h .= '</tbody></table></div>';
    if ((string) $e['result'] !== '') {
        $h .= '<p class="rm-acts">' . ai_explain_btn("Разбери отчёт стража Dewiar Server Panel об атаке на мои сайты.\n\n$sum\n\nИсточники:\n$ask\nОтветь тремя пунктами: что это была за атака и чего добивались; хватило ли того, что сделал страж; что стоит настроить, чтобы в следующий раз было спокойнее.",
            'Разобрать с ИИ-помощником') . '<a class="btn" href="?p=overview&amp;v=screen">Открыть «Экран»</a></p>';
    }
    return $h . '</section>';
}

function page_security_guard(): void
{
    $result = null;
    $op = form_post();
    if ($op === '!csrf') {
        $result = [1, 'Сессия устарела, обновите страницу'];
    } elseif ($op === 'mode' && isset(GUARD_MODES[(string) ($_POST['mode'] ?? '')])) {
        $result = helper(['guard-set', (string) $_POST['mode']]);
        audit('Страж: режим', GUARD_MODES[(string) $_POST['mode']][0], $result[0] === 0);
    }
    $open = preg_match('/^\d{8}-\d{6}$/', (string) ($_GET['e'] ?? '')) ? (string) $_GET['e'] : '';
    $g = helper_json(['guard', $open])['data'] ?? null;
    if (!is_array($g)) {
        ob_start();
        echo '<p class="alert">Страж не ответил. Обновите страницу; если не поможет, напишите разработчику.</p>';
        layout('Безопасность', 'security-guard', (string) ob_get_clean());
        return;
    }
    if (($_GET['op'] ?? '') === 'live') { // обновление без перезагрузки страницы
        header('Content-Type: text/html; charset=utf-8');
        echo guard_live($g, $open);
        return;
    }
    ob_start();
    if ($result) {
        echo '<p class="' . ($result[0] === 0 ? 'ok-msg' : 'alert') . '">' . nl2br(e(trim($result[1]))) . '</p>';
    }
    echo '<div id="guard-live" data-url="?p=security&amp;t=guard&amp;op=live' . ($open !== '' ? '&amp;e=' . e($open) : '') . '">' . guard_live($g, $open) . '</div>';
    if ($open !== '' && is_array($g['episode'])) {
        echo guard_episode($g['episode'], (int) $g['now']);
    }
    // Режим
    echo '<section class="panel" id="guard-mode"><h2>Режим стража</h2><div class="guard-modes">';
    foreach (GUARD_MODES as $id => [$name, $about]) {
        echo '<form method="post" action="?p=security&amp;t=guard#guard-mode" class="guard-mode' . ($id === $g['mode'] ? ' on' : '') . '">' . csrf_field() . '<input type="hidden" name="op" value="mode"><input type="hidden" name="mode" value="' . $id . '">'
            . '<b>' . e($name) . '</b>' . ($id === $g['mode'] ? ' <span class="badge ok">сейчас</span>' : '') . '<p>' . e($about) . '</p>' . ($id === $g['mode'] ? '' : '<button class="btn' . ($id === 'off' ? '' : ' primary') . '" type="submit">' . ($id === 'off' ? 'Выключить стража' : 'Включить') . '</button>') . '</form>';
    }
    $l = (array) $g['limits'];
    echo '</div><details class="guard-rules"><summary>Что страж делает и чего не делает никогда</summary><ul>'
        . '<li><b>Закрывает только по уликам.</b> Подбор пароля, поиск уязвимостей, шквал запросов: те же признаки, что на «Экране» помечены красным. Источник должен выглядеть так две проверки подряд, то есть около минуты.</li>'
        . '<li><b>Только на время.</b> Блокировка действует ' . (int) $g['hours'] . ' часа и снимается сама. Снять раньше можно на этой странице.</li>'
        . '<li><b>Только отдельные адреса.</b> Подсети страж не закрывает.</li>'
        . '<li><b>Кого не трогает.</b> Адреса, отмеченные на «Экране» своими. Адреса, с которых за последние две недели работали в панели. Сам сервер и домашнюю сеть. Настоящих роботов поисковиков. Если похоже, что перед сайтами стоит CDN, не закрывает никого.</li>'
        . '<li><b>Знает предел.</b> Не больше ' . (int) $l['hour'] . ' блокировок в час и ' . (int) $l['active'] . ' одновременно. Если нарушителей больше, это распределённая атака: страж останавливается и зовёт вас.</li>'
        . '<li><b>Больше ничего.</b> Не правит настройки, не останавливает службы, не трогает файлы. Решение принимает правило по счётчикам из журналов, а не ИИ: его нельзя уговорить текстом, подложенным в журнал. ИИ-помощник объясняет готовый отчёт по вашей кнопке.</li>'
        . '<li><b>Чего он не видит.</b> Содержимое форм и ошибки в логике самого сайта. Он видит то же, что журнал посещений: адреса страниц, коды ответов, частоту.</li>'
        . '</ul></details></section><script src="' . e(asset('guard.js')) . '" defer></script>';
    layout('Безопасность', 'security-guard', (string) ob_get_clean(), 'Страж сам замечает атаку, сам на время закрывает нарушителей и отчитывается. <a href="?p=help#guard">Как он работает</a>');
}
