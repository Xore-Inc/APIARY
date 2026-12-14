<?php
// tanner's PHP sandbox endpoint (#4629), run as `php -S 0.0.0.0:8088 server.php`.
//
// Why not upstream's entry point: mushorg/phpox's sandbox.py binds 127.0.0.1
// (tanner cannot reach it), reads a multipart `file` field (tanner's
// PHPSandboxHelper posts the code as the raw body) and runs a generated
// sandbox.php that needs the PHP 5 era BFR extension (rename_function /
// override_function), which no PHP 8 build has. The image used to run
// `php -S ... index.php` against a checkout without index.php, so every
// evaluation answered an HTML error and tanner logged "unexpected mimetype".
//
// The contract tanner reads is kept: POST the PHP code (raw body, or a
// multipart `file` field as upstream did), answer JSON
// {"stdout": <output>, "file_md5": <md5 of the code>}.
//
// Each evaluation runs as a separate `php -n` child:
//   * its own 0700 directory under the /tmp tmpfs, open_basedir set to it,
//     removed afterwards;
//   * every process, network, mail and ini-changing function disabled; the
//     command functions (system, exec, ...) and the host facts (php_uname,
//     phpinfo, get_current_user) are replaced by persona stubs (prepend.php),
//     the same idea as upstream's function replacement;
//   * no URL wrappers, 32 MB memory, 3 s CPU and 3 s wall clock (killed),
//     64 KB of output, an empty environment;
//   * the container has no route out (compose: phpox_net is internal, see
//     compose.yml), no capabilities, a read-only root and a pids limit.

declare(strict_types=1);

const MAX_CODE = 262144;
const MAX_OUT = 65536;
const WALL_S = 3.0;
const DISABLED = [
    'exec', 'system', 'shell_exec', 'passthru', 'popen', 'proc_open', 'proc_nice',
    'proc_terminate', 'proc_get_status', 'proc_close', 'pcntl_exec', 'pcntl_fork',
    'pcntl_signal', 'mail', 'mb_send_mail', 'fsockopen', 'pfsockopen',
    'stream_socket_client', 'stream_socket_server', 'stream_socket_pair',
    'socket_create', 'socket_create_pair', 'socket_create_listen', 'socket_connect',
    'curl_init', 'curl_exec', 'curl_multi_init', 'curl_multi_exec', 'curl_share_init',
    'dl', 'putenv', 'symlink', 'link', 'chmod', 'chown', 'chgrp', 'lchown', 'lchgrp',
    'ini_set', 'ini_alter', 'ini_restore', 'set_include_path', 'set_time_limit',
    'php_uname', 'phpinfo', 'get_current_user', 'gethostname', 'getmyuid', 'getmygid',
    'posix_getpwuid', 'posix_getpwnam', 'posix_getlogin', 'posix_uname', 'posix_kill',
    'posix_setuid', 'posix_setgid', 'posix_getuid', 'posix_geteuid', 'posix_getgid',
    'posix_getegid', 'posix_getgroups', 'posix_mkfifo',
];

function answer(int $code, array $body): bool
{
    http_response_code($code);
    header('Content-Type: application/json');
    echo json_encode($body, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
    return true;
}

function remove_tree(string $dir): void
{
    if (!is_dir($dir) || is_link($dir)) {
        @unlink($dir);
        return;
    }
    foreach (scandir($dir) ?: [] as $name) {
        if ($name !== '.' && $name !== '..') {
            remove_tree($dir . '/' . $name);
        }
    }
    @rmdir($dir);
}

function evaluate(string $code): string
{
    $dir = sys_get_temp_dir() . '/phpox-' . bin2hex(random_bytes(8));
    if (!mkdir($dir, 0700)) {
        return '';
    }
    try {
        file_put_contents($dir . '/payload.php', $code);
        copy(__DIR__ . '/prepend.php', $dir . '/prepend.php');
        $cmd = [
            PHP_BINARY, '-n',
            '-d', 'display_errors=0', '-d', 'log_errors=0', '-d', 'html_errors=0',
            '-d', 'open_basedir=' . $dir,
            '-d', 'disable_functions=' . implode(',', DISABLED),
            '-d', 'allow_url_fopen=0', '-d', 'allow_url_include=0',
            '-d', 'memory_limit=32M', '-d', 'max_execution_time=3',
            '-d', 'auto_prepend_file=' . $dir . '/prepend.php',
            '-f', $dir . '/payload.php',
        ];
        $spec = [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']];
        $proc = proc_open($cmd, $spec, $pipes, $dir, []);
        if (!is_resource($proc)) {
            return '';
        }
        stream_set_blocking($pipes[1], false);
        $out = '';
        $deadline = microtime(true) + WALL_S;
        while (strlen($out) < MAX_OUT) {
            $left = $deadline - microtime(true);
            if ($left <= 0) {
                break;
            }
            $r = [$pipes[1]];
            $w = $e = null;
            if (@stream_select($r, $w, $e, 0, (int) min(200000, $left * 1e6)) > 0) {
                $chunk = fread($pipes[1], 8192);
                if ($chunk !== false && $chunk !== '') {
                    $out .= $chunk;
                    continue;
                }
                if (feof($pipes[1])) {
                    break;
                }
            }
        }
        proc_terminate($proc, 9);
        fclose($pipes[1]);
        proc_close($proc);
        return substr($out, 0, MAX_OUT);
    } finally {
        remove_tree($dir);
    }
}

/* tanner's php_code_injection emulator sends the attacker's expression inside
 * eval('$a = CODE'); between the PHP open and close tags, without escaping it,
 * so every CODE with a single quote in it (system('id'); is the usual one) is
 * a parse error before it runs (#4629). That one fixed form is unwrapped and
 * CODE runs as written; anything else runs unchanged. */
function unwrap(string $code): string
{
    $head = "<?php eval('\$a = ";
    $tail = "'); ?>";
    if (strlen($code) > strlen($head) + strlen($tail) && str_starts_with($code, $head) && str_ends_with($code, $tail)) {
        return "<?php\n\$a = " . substr($code, strlen($head), -strlen($tail)) . "\n";
    }
    return $code;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    return answer(405, ['error' => 'POST the PHP code']);
}
if (isset($_FILES['file']['tmp_name']) && is_uploaded_file($_FILES['file']['tmp_name'])) {
    $code = (string) file_get_contents($_FILES['file']['tmp_name'], false, null, 0, MAX_CODE + 1);
} else {
    $code = (string) file_get_contents('php://input', false, null, 0, MAX_CODE + 1);
}
if ($code === '' || strlen($code) > MAX_CODE) {
    return answer(400, ['error' => 'empty or too large']);
}
return answer(200, ['stdout' => evaluate(unwrap($code)), 'file_md5' => md5($code)]);
