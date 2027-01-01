<?php
/**
 * Правила сайта и история его настроек.
 *
 * Правила. Особое поведение для отдельных адресов сайта (передать на другой адрес, переадресовать, закрыть) задаётся
 * полями, а не правкой текста. Панель сама пишет директивы nginx в отдельный файл и подключает его к сайту одной строкой
 * include. Поэтому правила не пропадают, когда панель пересобирает настройки сайта (сертификат, версия PHP), и работают
 * одинаково для сайтов, созданных в панели и вне её.
 *
 * Проверка в три шага: поля при вводе; nginx — всё целиком; настоящий запрос главной страницы до и после.
 * Не прошло — прежние файлы возвращаются, сайт работает как раньше.
 *
 * История. Каждое изменение настроек сайта через панель (правила, редактор настроек, возврат) оставляет снимок всех
 * файлов сайта. К любому снимку можно вернуться: тоже с проверкой и откатом.
 */

const RULES_DIR = '/etc/dewiar-panel/rules';        // правила в виде данных: <домен>.json
const RULES_NGX = '/etc/nginx/dewiar-rules';        // то, что читает nginx: <домен>.conf
const RULES_MAX = 40;
const HISTORY_DIR = '/var/backups/dewiar-panel/history';
const HISTORY_KEEP = 60;
const RULES_PATH_RE = '~^/[A-Za-z0-9._\~!&\'()*+,=:@%/-]{0,199}$~';

function rules_ngx_file(string $domain): string
{
    return RULES_NGX . "/$domain.conf";
}

function rules_include_line(string $domain): string
{
    return 'include ' . rules_ngx_file($domain) . '; # dewiar-rules';
}

function rules_read(string $domain): array
{
    $r = json_decode((string) @file_get_contents(RULES_DIR . "/$domain.json"), true);
    return is_array($r) && isset($r['rules']) && is_array($r['rules']) ? array_values($r['rules']) : [];
}

/** Приводит правило к известным полям и проверяет его. Возвращает [правило, ошибки по полям]. */
function rules_clean(array $in): array
{
    $r = [
        'id' => preg_match('/^[a-f0-9]{8}$/', (string) ($in['id'] ?? '')) ? (string) $in['id'] : bin2hex(random_bytes(4)),
        'on' => !isset($in['on']) || !empty($in['on']),
        'name' => trim(mb_substr((string) preg_replace('/[\x00-\x1f\x7f]+/u', ' ', (string) ($in['name'] ?? '')), 0, 60)),
        'match' => in_array($in['match'] ?? '', ['exact', 'prefix', 'regex'], true) ? (string) $in['match'] : 'exact',
        'path' => trim((string) ($in['path'] ?? '')),
        'action' => in_array($in['action'] ?? '', ['proxy', 'redirect', 'deny'], true) ? (string) $in['action'] : 'proxy',
        'target' => trim((string) ($in['target'] ?? '')),
        'timeout' => (int) ($in['timeout'] ?? 0),
        'stream' => !empty($in['stream']),
        'ws' => !empty($in['ws']),
        'body' => (int) ($in['body'] ?? 0),
        'host' => !isset($in['host']) || !empty($in['host']),
        'code' => (int) ($in['code'] ?? 0),
        'query' => !empty($in['query']),
    ];
    $e = [];
    if ($r['match'] === 'regex') {
        if ($r['path'] === '' || strlen($r['path']) > 200 || preg_match('/[\s"{};#\\\\]$|[\s"{};#]/', $r['path'])) {
            $e['path'] = 'В шаблоне не должно быть пробелов, кавычек, фигурных скобок, точки с запятой и решётки.';
        } elseif (@preg_match('~' . str_replace('~', '\~', $r['path']) . '~', '') === false) {
            $e['path'] = 'Шаблон записан с ошибкой: проверьте скобки и обратные косые черты.';
        }
    } elseif (!preg_match(RULES_PATH_RE, $r['path'])) {
        $e['path'] = $r['path'] === '' ? 'Укажите адрес на сайте, например /api/ или /old-page.html.'
            : ($r['path'][0] !== '/' ? 'Адрес начинается с косой черты: /' . $r['path'] : 'В адресе есть знак, который здесь не допускается: пробел, кавычка, точка с запятой, фигурная скобка или знак доллара.');
    } elseif ($r['match'] === 'prefix' && substr($r['path'], -1) !== '/' && $r['path'] !== '/') {
        $e['path'] = 'Для «всё, что начинается с» адрес должен заканчиваться косой чертой: ' . $r['path'] . '/. Иначе правило заденет и соседние адреса, например ' . $r['path'] . '-old.';
    }
    if ($r['action'] === 'proxy') {
        if (!preg_match('~^https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?)(:\d{1,5})?(/[A-Za-z0-9._\~!&\'()*+,=:@%/-]*)?$~', $r['target'])) {
            $e['target'] = $r['target'] === '' ? 'Укажите, куда передавать запросы: например http://127.0.0.1:3000.'
                : (!preg_match('~^https?://~', $r['target']) ? 'Адрес начинается с http:// или https://.' : 'Адрес записан с ошибкой. Пример: http://127.0.0.1:3000 или http://127.0.0.1:8080/app/.');
        } elseif (preg_match('~:(\d+)(/|$)~', $r['target'], $pm) && ((int) $pm[1] < 1 || (int) $pm[1] > 65535)) {
            $e['target'] = 'Номер порта должен быть от 1 до 65535.';
        }
        if ($r['timeout'] !== 0 && ($r['timeout'] < 5 || $r['timeout'] > 3600)) {
            $e['timeout'] = 'Время ожидания: от 5 до 3600 секунд. Пусто — как у nginx по умолчанию, 60 секунд.';
        }
        if ($r['body'] !== 0 && ($r['body'] < 1 || $r['body'] > 4096)) {
            $e['body'] = 'Размер загрузки: от 1 до 4096 МБ. Пусто — как у сайта.';
        }
        $r['code'] = 0;
        $r['query'] = false;
    } elseif ($r['action'] === 'redirect') {
        if (!preg_match('~^(https?://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:\d{1,5})?)?(/[A-Za-z0-9._\~!&\'()*+,=:@%/?#-]*)?$~', $r['target']) || $r['target'] === '') {
            $e['target'] = $r['target'] === '' ? 'Укажите, куда переадресовать: адрес на этом сайте (/new-page) или полный адрес (https://example.com/page).'
                : 'Адрес записан с ошибкой. Допустимо: /new-page или https://example.com/page.';
        } elseif ($r['match'] !== 'regex' && $r['target'] === $r['path']) {
            $e['target'] = 'Правило переадресует адрес на самого себя: получится бесконечный круг.';
        }
        $r['code'] = in_array($r['code'], [301, 302], true) ? $r['code'] : 302;
        $r['timeout'] = $r['body'] = 0;
        $r['stream'] = $r['ws'] = false;
    } else {
        $r['code'] = in_array($r['code'], [403, 404], true) ? $r['code'] : 403;
        $r['target'] = '';
        $r['timeout'] = $r['body'] = 0;
        $r['stream'] = $r['ws'] = $r['query'] = false;
        if ($r['match'] !== 'regex' && $r['path'] === '/') {
            $e['path'] = 'Это правило закрыло бы весь сайт. Чтобы выключить сайт, остановите его на странице сайта.';
        }
    }
    return [$r, $e];
}

/** Проверяет список правил целиком. Возвращает [правила, ошибки: id → поле → текст]. */
function rules_check(array $list): array
{
    $out = [];
    $errors = [];
    $seen = [];
    foreach (array_slice(array_values($list), 0, RULES_MAX) as $in) {
        if (!is_array($in)) {
            continue;
        }
        [$r, $e] = rules_clean($in);
        $key = $r['match'] . ' ' . $r['path'];
        if ($r['on'] && !isset($e['path']) && isset($seen[$key])) {
            $e['path'] = 'Для этого адреса уже есть включённое правило. Двух правил на один адрес nginx не примет.';
        }
        if ($r['on']) {
            $seen[$key] = true;
        }
        $out[] = $r;
        if ($e) {
            $errors[$r['id']] = $e;
        }
    }
    if (count($list) > RULES_MAX) {
        $errors['_'] = ['list' => 'У сайта не может быть больше ' . RULES_MAX . ' правил.'];
    }
    return [$out, $errors];
}

/** Директивы nginx для одного правила. */
function rules_ngx_one(array $r): string
{
    $loc = $r['match'] === 'exact' ? '= ' . $r['path'] : ($r['match'] === 'prefix' ? '^~ ' . $r['path'] : '~ "' . $r['path'] . '"');
    $b = [];
    if ($r['action'] === 'proxy') {
        $b[] = 'proxy_pass ' . $r['target'] . ';';
        $b[] = 'proxy_http_version 1.1;';
        if ($r['host']) {
            $b[] = 'proxy_set_header Host $host;';
        }
        $b[] = 'proxy_set_header X-Real-IP $remote_addr;';
        $b[] = 'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;';
        $b[] = 'proxy_set_header X-Forwarded-Proto $scheme;';
        if ($r['ws']) {
            $b[] = 'proxy_set_header Upgrade $http_upgrade;';
            $b[] = 'proxy_set_header Connection $dewiar_connection;';
        }
        if ($r['stream']) {
            $b[] = 'proxy_buffering off;';
            $b[] = 'proxy_request_buffering off;';
        }
        if ($r['timeout']) {
            $b[] = "proxy_read_timeout {$r['timeout']}s;";
            $b[] = "proxy_send_timeout {$r['timeout']}s;";
        }
        if ($r['body']) {
            $b[] = "client_max_body_size {$r['body']}m;";
        }
    } elseif ($r['action'] === 'redirect') {
        $b[] = "return {$r['code']} " . $r['target'] . ($r['query'] && strpos($r['target'], '?') === false ? '$is_args$args' : '') . ';';
    } else {
        $b[] = "return {$r['code']};";
    }
    return ($r['name'] !== '' ? '# ' . str_replace(["\r", "\n"], ' ', $r['name']) . "\n" : '') . "location $loc {\n    " . implode("\n    ", $b) . "\n}\n";
}

function rules_ngx(string $domain, array $rules): string
{
    $t = "# Правила сайта $domain. Файл пишет Dewiar Server Panel: «Сайты» → сайт → «Правила сайта». Правки вручную будут затёрты.\n";
    foreach ($rules as $r) {
        if ($r['on']) {
            $t .= "\n" . rules_ngx_one($r);
        }
    }
    return $t;
}

/** Правило словами: для списка, истории и сообщений. */
function rules_words(array $r): string
{
    $where = ['exact' => 'Точно ', 'prefix' => 'Всё, что начинается с ', 'regex' => 'По шаблону '][$r['match']] . $r['path'];
    if ($r['action'] === 'proxy') {
        $opt = array_filter([$r['stream'] ? 'ответ сразу, без накопления' : '', $r['ws'] ? 'WebSocket' : '', $r['timeout'] ? "ждать до {$r['timeout']} с" : '', $r['body'] ? "загрузка до {$r['body']} МБ" : '']);
        return "$where → передать на {$r['target']}" . ($opt ? ' (' . implode(', ', $opt) . ')' : '');
    }
    if ($r['action'] === 'redirect') {
        return "$where → переадресовать на {$r['target']} (" . ($r['code'] === 301 ? 'навсегда, 301' : 'временно, 302') . ')';
    }
    return "$where → закрыть доступ (ответ {$r['code']})";
}

/** Файл с map для WebSocket: один на сервер, на уровне http. Нужен правилам с отметкой «WebSocket». */
function rules_map_file(): ?string
{
    $dir = (string) (site_options()['conf_dir'] ?? '');
    return $dir !== '' ? "$dir/dewiar-00-map.conf" : null;
}

function rules_map_ensure(): void
{
    $f = rules_map_file();
    if ($f !== null && !is_file($f)) {
        file_put_contents($f, "# Создано Dewiar Server Panel: заголовок Connection для WebSocket\nmap \$http_upgrade \$dewiar_connection {\n    default upgrade;\n    '' close;\n}\n");
    }
}

/**
 * Ставит или убирает строку include в блоках server этого сайта. Возвращает новый текст файла.
 * Строка ставится после server_name в каждом блоке, который отдаёт сайт; блоки, которые только переадресуют
 * (например, с http на https), не трогаются.
 */
function rules_include_apply(string $src, string $domain, bool $on, ?string $file = null, string $tag = 'dewiar-rules'): string
{
    $file = $file ?? rules_ngx_file($domain); // этим же путём подключаются ловушки: другой файл и другая пометка
    $line = "include $file; # $tag";
    $src = (string) preg_replace('~^[ \t]*include[ \t]+' . preg_quote($file, '~') . ';[^\n]*\n~m', '', $src);
    if (!$on) {
        return $src;
    }
    $st = ngx_statements($src);
    $insert = []; // позиция в тексте → отступ
    foreach ($st as $i => $s) {
        if ($s[1] !== 'server' || $s[4] !== '{') {
            continue;
        }
        $d = $s[0] + 1;
        $namePos = null;
        $redirectOnly = false;
        $inRootLoc = false;
        for ($j = $i + 1; $j < count($st) && $st[$j][0] >= $d; $j++) {
            [$depth, $text, $start, $end, $term] = $st[$j];
            if ($depth === $d && preg_match('/^server_name\s+(.+)$/s', $text, $m) && in_array($domain, preg_split('/\s+/', strtolower(trim($m[1]))) ?: [], true)) {
                $namePos = $end;
            }
            if ($depth === $d && preg_match('/^return\s+30[1278]\b/', $text)) {
                $redirectOnly = true;
            }
            if ($depth === $d && $term === '{') {
                $inRootLoc = (bool) preg_match('~^location\s+/$~', $text);
            } elseif ($depth === $d + 1 && $inRootLoc && preg_match('/^return\s+30[1278]\b/', $text)) {
                $redirectOnly = true;
            }
        }
        if ($namePos !== null && !$redirectOnly) {
            $ls = strrpos(substr($src, 0, $namePos), "\n");
            preg_match('/^[ \t]*/', substr($src, $ls === false ? 0 : $ls + 1, 40), $ind);
            $nl = strpos($src, "\n", $namePos);
            $insert[$nl === false ? strlen($src) : $nl + 1] = $ind[0];
        }
    }
    krsort($insert);
    foreach ($insert as $pos => $indent) {
        $src = substr($src, 0, $pos) . $indent . $line . "\n" . substr($src, $pos);
    }
    return $src;
}

/** Ошибку nginx — человеческими словами, когда причина понятна. */
function rules_ngx_error(string $err): string
{
    $err = trim($err);
    if (preg_match('/host not found in upstream "([^"]+)"/', $err, $m)) {
        return "nginx не знает адрес «{$m[1]}»: такое имя не находится. Проверьте адрес, на который правило передаёт запросы. Если это имя группы серверов (upstream), она должна быть описана в настройках nginx.\n\n$err";
    }
    if (preg_match('/duplicate location "([^"]+)"/', $err, $m)) {
        return "У сайта уже есть правило для адреса «{$m[1]}» в его собственных настройках: двух правил на один адрес nginx не принимает. Измените адрес правила или уберите прежний блок в редакторе настроек.\n\n$err";
    }
    if (strpos($err, 'unknown "dewiar_connection" variable') !== false) {
        return "nginx не видит служебный файл панели для WebSocket. Снимите у правила отметку «WebSocket» или напишите разработчику.\n\n$err";
    }
    return $err;
}

/* ---------- История настроек сайта ---------- */

/** Файлы, из которых складываются настройки сайта: его файлы nginx и два файла правил. */
function history_files(string $domain, array $site): array
{
    $out = [];
    foreach (array_merge((array) $site['files'], [rules_ngx_file($domain), RULES_DIR . "/$domain.json", traps_ngx_file($domain)]) as $f) {
        $out[$f] = is_file($f) ? (string) file_get_contents($f) : null;
    }
    return $out;
}

function history_list(string $domain): array
{
    $out = [];
    foreach (glob(HISTORY_DIR . "/$domain/*.json") ?: [] as $f) {
        $s = json_decode((string) @file_get_contents($f), true);
        if (is_array($s)) {
            $out[] = ['id' => (string) $s['id'], 'time' => (int) $s['time'], 'user' => (string) $s['user'], 'note' => (string) $s['note']];
        }
    }
    usort($out, function ($a, $b) {
        return strcmp($b['id'], $a['id']);
    });
    return $out;
}

function history_get(string $domain, string $id): ?array
{
    $s = preg_match('/^\d{8}-\d{6}-\d{2}$/', $id) ? json_decode((string) @file_get_contents(HISTORY_DIR . "/$domain/$id.json"), true) : null;
    return is_array($s) ? $s : null;
}

/** Запоминает нынешнее состояние настроек сайта. Если оно не отличается от последнего снимка, ничего не пишет. */
function history_snap(string $domain, array $site, string $note, string $user): ?string
{
    $files = history_files($domain, $site);
    $last = history_list($domain)[0] ?? null;
    if ($last && (history_get($domain, $last['id'])['files'] ?? null) === $files) {
        return null;
    }
    $dir = HISTORY_DIR . "/$domain";
    if (!is_dir($dir)) {
        mkdir($dir, 0700, true);
    }
    for ($n = 0; $n < 99 && is_file("$dir/" . ($id = date('Ymd-His') . sprintf('-%02d', $n)) . '.json'); $n++);
    file_put_contents("$dir/$id.json", json_encode(['id' => $id, 'time' => time(), 'user' => mb_substr($user, 0, 40), 'note' => mb_substr($note, 0, 200), 'files' => $files],
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
    chmod("$dir/$id.json", 0600);
    $all = glob("$dir/*.json") ?: [];
    sort($all);
    foreach (array_slice($all, 0, max(0, count($all) - HISTORY_KEEP)) as $old) {
        @unlink($old);
    }
    return $id;
}

/** Записывает набор файлов (null — файла быть не должно). */
function history_put(array $files): void
{
    foreach ($files as $path => $content) {
        if ($content === null) {
            if (is_file($path)) {
                unlink($path);
            }
        } else {
            if (!is_dir(dirname($path))) {
                mkdir(dirname($path), 0755, true);
            }
            file_put_contents($path, $content);
        }
    }
    if (is_dir(RULES_DIR)) {
        @chmod(RULES_DIR, 0700);
    }
}

/**
 * Общий путь любого изменения настроек сайта: записать новые файлы, проверить nginx, сравнить ответ сайта до и после,
 * при неудаче вернуть прежние. $skipProbe — правило само меняет главную страницу, сравнивать её незачем.
 */
function settings_apply(string $domain, array $site, array $new, string $note, string $user, bool $skipProbe = false): array
{
    $old = [];
    foreach ($new as $path => $_) {
        $old[$path] = is_file($path) ? (string) file_get_contents($path) : null;
    }
    history_snap($domain, $site, 'Состояние до изменений', $user); // чтобы было куда вернуться, даже если это первое изменение
    $before = $skipProbe ? null : adopt_probe($domain, $site);
    history_put($new);
    $undo = function (string $why) use ($old): void {
        history_put($old);
        nginx_test_reload();
        fail("Изменения отменены, сайт работает на прежних настройках.\n$why");
    };
    if (($err = nginx_test_reload()) !== null) {
        $undo(rules_ngx_error($err));
    }
    usleep(500000); // nginx перечитывает настройки не мгновенно: проверять сайт сразу значит спросить прежние процессы
    $after = null;
    if ($before !== null && $before[0] >= 200 && $before[0] < 400) {
        $after = adopt_probe($domain, $site);
        if (($why = adopt_diff($before, $after)) !== '') {
            $undo(str_replace('После переключения', 'После изменений', $why));
        }
    }
    history_snap($domain, load_sites(false)[$domain] ?? $site, $note, $user);
    return [$before, $after];
}

function rules_site(string $domain): array
{
    $sites = preg_match(DOMAIN_RE, $domain) ? load_sites(false) : [];
    if (!isset($sites[$domain])) {
        fail('Такого сайта нет в настройках nginx.');
    }
    return $sites[$domain];
}

/** Для страницы: правила, их запись словами и в nginx, история. */
function rules_report(string $domain): array
{
    $site = rules_site($domain);
    $rules = rules_read($domain);
    $text = implode("\n", array_map(function ($f) {
        return (string) @file_get_contents($f);
    }, (array) $site['files']));
    $meta = site_meta($domain);
    return ['domain' => $domain, 'managed' => $meta !== null, 'ssl' => !empty($site['ssl']),
        'proxy' => $meta && ($meta['type'] ?? '') === 'proxy' ? ['gen' => (int) ($meta['proxy_gen'] ?? 1), 'body' => (int) ($meta['body_mb'] ?? 0), 'url' => (string) $meta['proxy_url']] : null,
        'rules' => array_map(function ($r) {
            return $r + ['words' => rules_words($r), 'ngx' => rules_ngx_one($r)];
        }, $rules),
        'connected' => strpos($text, rules_include_line($domain)) !== false, 'max' => RULES_MAX, 'history' => history_list($domain)];
}

function rules_save(string $domain, string $user): void
{
    $site = rules_site($domain);
    $in = stdin_json();
    [$rules, $errors] = rules_check((array) ($in['rules'] ?? []));
    if ($errors) {
        $first = reset($errors);
        fail('Правила не сохранены: ' . reset($first));
    }
    $active = array_filter($rules, function ($r) {
        return $r['on'];
    });
    $new = [];
    $meta = site_meta($domain);
    foreach ((array) $site['files'] as $f) {
        $src = (string) file_get_contents($f);
        // Файл сайта, созданного в панели, без ручных правок: пишем его так же, как панель напишет при следующем пересоздании.
        // Иначе (чужой сайт или файл правили руками) меняем в нём одну строку, остальное не трогаем.
        $out = $meta && $f === $meta['conf'] && $src === gen_site_conf($meta) ? gen_site_conf($meta, (bool) $active) : rules_include_apply($src, $domain, (bool) $active);
        if ($out !== $src) {
            $new[$f] = $out;
        }
    }
    $connected = false;
    foreach ((array) $site['files'] as $f) {
        $connected = $connected || strpos($new[$f] ?? (string) file_get_contents($f), rules_include_line($domain)) !== false;
    }
    if ($active && !$connected) {
        fail('Не удалось найти в настройках сайта блок server, к которому подключить правила. Правила не сохранены, ничего не изменено.');
    }
    $new[rules_ngx_file($domain)] = $active ? rules_ngx($domain, $rules) : null;
    $new[RULES_DIR . "/$domain.json"] = $rules ? json_encode(['rules' => $rules], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) : null;
    if (array_filter($active, function ($r) {
        return $r['ws'];
    })) {
        rules_map_ensure();
    }
    $whole = (bool) array_filter($active, function ($r) { // правило само отвечает за главную страницу: сравнивать её до и после незачем
        return $r['match'] === 'regex' ? (bool) @preg_match('~' . str_replace('~', '\~', $r['path']) . '~', '/') : $r['path'] === '/';
    });
    $note = trim((string) ($in['note'] ?? '')) ?: 'Изменены правила сайта';
    [$before, $after] = settings_apply($domain, $site, $new, $note, $user, $whole);
    echo "Сохранено и применено: $note.\n";
    if ($after !== null) {
        echo "Главная страница отвечает как раньше: код {$after[0]}" . ($after[2] !== '' ? ", «{$after[2]}»" : '') . ".\n";
    } elseif ($whole) {
        echo "Правило касается главной страницы, поэтому панель не сравнивала её до и после. Откройте сайт и проверьте сами.\n";
    }
    foreach ($active as $r) { // что отвечает адрес правила сейчас: не проверка, а сведение
        if ($r['match'] === 'exact') {
            $p = adopt_probe($domain, ['ssl' => !empty($site['ssl']), 'cert' => $site['cert'] ?? '', 'listens' => $site['listens'] ?? [], 'path' => $r['path']]);
            echo "{$r['path']} сейчас отвечает: " . ($p[0] ? "код {$p[0]}" : 'нет ответа') . ".\n";
        }
    }
    exit(0);
}

function rules_restore(string $domain, string $id, string $user): void
{
    $site = rules_site($domain);
    $snap = history_get($domain, $id);
    if (!$snap) {
        fail('Такого состояния в истории нет.');
    }
    $now = history_files($domain, $site);
    $snap['files'] = (array) $snap['files'] + array_intersect_key($now, [traps_ngx_file($domain) => 1]); // состояния, снятые до появления ловушек, про их файл не знают: его не трогаем
    if (array_diff(array_keys((array) $snap['files']), array_keys($now)) || array_diff(array_keys($now), array_keys((array) $snap['files']))) {
        fail('С тех пор у сайта изменился состав файлов настроек (например, сайт перевели под управление панели). Вернуться к этому состоянию кнопкой нельзя.');
    }
    if ($snap['files'] === $now) {
        fail('Сайт и сейчас в этом состоянии: возвращать нечего.');
    }
    [, $after] = settings_apply($domain, $site, (array) $snap['files'], 'Возврат к состоянию от ' . date('d.m.Y H:i:s', (int) $snap['time']), $user);
    echo 'Настройки сайта возвращены к состоянию от ' . date('d.m.Y H:i', (int) $snap['time']) . ".\n" . ($after !== null ? "Главная страница отвечает: код {$after[0]}.\n" : '');
    exit(0);
}

/**
 * Сайт-приложение, созданный в панели: перевести на нынешние настройки (ответ по частям, WebSocket, долгие запросы,
 * загрузка файлов) или изменить размер загрузки. Без apply только показывает, каким станет файл.
 */
function proxy_tune(string $domain, string $user): void
{
    $site = rules_site($domain);
    $m = site_meta($domain);
    if (!$m || ($m['type'] ?? '') !== 'proxy') {
        fail('Это не сайт-приложение, созданный в панели.');
    }
    $in = stdin_json();
    $body = (int) ($in['body'] ?? ($m['body_mb'] ?? 64));
    if ($body < 1 || $body > 4096) {
        fail('Размер загрузки: от 1 до 4096 МБ.');
    }
    $gen = (int) ($m['proxy_gen'] ?? 1);
    $new = ['proxy_gen' => 2, 'body_mb' => $body] + $m;
    $cur = (string) file_get_contents($m['conf']);
    $text = gen_site_conf($new);
    if (empty($in['apply'])) {
        echo json_encode(['current' => $cur, 'new' => $text, 'manual' => $cur !== gen_site_conf($m), 'gen' => $gen], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        exit(0);
    }
    if ($cur === $text) {
        fail('Изменений нет: сайт уже настроен так.');
    }
    rules_map_ensure();
    $note = $gen < 2 ? 'Обновлены настройки сайта-приложения' : "Размер загрузки: $body МБ";
    [, $after] = settings_apply($domain, $site, [$m['conf'] => $text], $note, $user);
    file_put_contents(META_DIR . "/$domain.json", json_encode($new, JSON_UNESCAPED_SLASHES));
    echo "Сохранено и применено: $note.\n" . ($after !== null ? "Главная страница отвечает как раньше: код {$after[0]}" . ($after[2] !== '' ? ", «{$after[2]}»" : '') . ".\n" : '');
    exit(0);
}

function rules_dispatch(string $cmd, array $argv): bool
{
    $json = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;
    $d = strtolower((string) ($argv[2] ?? ''));
    switch ($cmd) {
        case 'rules-get':
            echo json_encode(rules_report($d), $json);
            return true;
        case 'rules-preview': // проверка полей без изменений: что не так и что получится в nginx
            $in = stdin_json();
            [$rules, $errors] = rules_check((array) ($in['rules'] ?? []));
            echo json_encode(['errors' => $errors ?: new stdClass(), 'rules' => array_map(function ($r) {
                return ['id' => $r['id'], 'words' => rules_words($r), 'ngx' => rules_ngx_one($r)];
            }, $rules)], $json);
            return true;
        case 'rules-save':
            rules_save($d, (string) ($argv[3] ?? ''));
            return true;
        case 'rules-history':
            rules_site($d);
            $snap = history_get($d, (string) ($argv[3] ?? ''));
            if (!$snap) {
                fail('Такого состояния в истории нет.');
            }
            $prev = null;
            foreach (history_list($d) as $h) {
                if (strcmp($h['id'], $snap['id']) < 0) {
                    $prev = history_get($d, $h['id']);
                    break;
                }
            }
            echo json_encode(['snap' => $snap, 'prev' => $prev, 'current' => history_files($d, rules_site($d)) === $snap['files']], $json);
            return true;
        case 'proxy-tune':
            proxy_tune($d, (string) ($argv[3] ?? ''));
            return true;
        case 'rules-restore':
            rules_restore($d, (string) ($argv[3] ?? ''), (string) ($argv[4] ?? ''));
            return true;
    }
    return false;
}
