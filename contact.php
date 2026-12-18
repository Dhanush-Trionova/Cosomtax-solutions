<?php
/**
 * Cosomtax Solution — contact form handler for Apache/cPanel shared hosting.
 *
 * Accepts POST from the same origin:
 *  - JSON (fetch from the React form)      -> JSON response {"ok":true} / {"ok":false,"error":"..."}
 *  - form-encoded (native post, no JS yet) -> 303 redirect to /contact/?sent=1 or /contact/?error=1
 * Validates input, applies honeypot, minimum fill-time (JSON only), per-IP rate limit and
 * link-spam checks, then sends the enquiry via mail().
 */

ini_set('display_errors', '0');

// ---- Configuration ---------------------------------------------------------------
// Recipient of enquiries (keep in sync with src/config/site.ts -> contact.email).
$RECIPIENT_EMAIL = 'cosomtaxsolution@gmail.com';
// Sender address. Use an address on your own domain so SPF/DKIM pass.
// TODO(owner): create this mailbox (or an alias) in cPanel, or change it to one that exists.
$FROM_EMAIL = 'no-reply@cosomtaxsolution.com';
$FROM_NAME = 'Cosomtax Website';
// Minimum time (ms) a human needs to fill the form (checked for JS submissions only).
$MIN_FILL_MS = 3000;
// Rate limit: max submissions per IP per window.
$RATE_LIMIT_MAX = 5;
$RATE_LIMIT_WINDOW = 600; // seconds
// Maximum number of links allowed in a message.
$MAX_URLS = 3;
// Where native (no-JS) submissions are redirected.
$FORM_PAGE = '/contact/';
// -------------------------------------------------------------------------------------

$contentType = strtolower($_SERVER['CONTENT_TYPE'] ?? '');
$IS_JSON = strpos($contentType, 'application/json') !== false;

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

/** Finish the request: JSON for fetch submissions, 303 redirect for native form posts. */
function finish($status, $ok, $error = '', $extra = [])
{
    global $IS_JSON, $FORM_PAGE;
    if (!$IS_JSON && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        header('Location: ' . $FORM_PAGE . ($ok ? '?sent=1' : '?error=1'), true, 303);
        exit;
    }
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($ok ? ['ok' => true] : array_merge(['ok' => false, 'error' => $error], $extra));
    exit;
}

function is_valid_utf8($value)
{
    if (!is_string($value)) {
        return true;
    }
    if (function_exists('mb_check_encoding')) {
        return mb_check_encoding($value, 'UTF-8');
    }
    return preg_match('//u', $value) === 1;
}

function clean_line($value, $max)
{
    $value = is_string($value) ? $value : '';
    // Strip CR/LF and other control characters (prevents header injection).
    $value = preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value) ?? '';
    $value = trim($value);
    return function_exists('mb_substr') ? mb_substr($value, 0, $max) : substr($value, 0, $max);
}

function clean_text($value, $max)
{
    $value = is_string($value) ? $value : '';
    // Keep newlines and tabs in the message body, drop other control characters.
    $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/u', '', $value) ?? '';
    $value = trim(str_replace("\r\n", "\n", $value));
    return function_exists('mb_substr') ? mb_substr($value, 0, $max) : substr($value, 0, $max);
}

/** File-based sliding-window rate limit per IP (hashed filename, flock-protected). */
function rate_limited($ip, $max, $window)
{
    $file = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'cosomtax_rl_' . hash('sha256', 'cosomtax|' . $ip);
    $fh = @fopen($file, 'c+');
    if (!$fh) {
        return false; // fail open: never block real enquiries because of a temp-dir problem
    }
    $limited = false;
    if (flock($fh, LOCK_EX)) {
        $raw = stream_get_contents($fh);
        $times = json_decode($raw ?: '[]', true);
        $times = is_array($times) ? $times : [];
        $now = time();
        $times = array_values(array_filter($times, function ($t) use ($now, $window) {
            return is_int($t) && $t > $now - $window;
        }));
        if (count($times) >= $max) {
            $limited = true;
        } else {
            $times[] = $now;
        }
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($times));
        fflush($fh);
        flock($fh, LOCK_UN);
    }
    fclose($fh);
    return $limited;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    finish(405, false, 'Method not allowed.');
}

// ---- Same-origin check ----------------------------------------------------------------
$host = strtolower($_SERVER['HTTP_HOST'] ?? '');
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$referer = $_SERVER['HTTP_REFERER'] ?? '';
$source = $origin !== '' ? $origin : $referer;
$sourceHost = '';
if ($source !== '') {
    $sourceHost = strtolower((string) parse_url($source, PHP_URL_HOST));
    $port = parse_url($source, PHP_URL_PORT);
    if ($port) {
        $sourceHost .= ':' . $port;
    }
}
if ($host === '' || $sourceHost === '' || $sourceHost !== $host) {
    finish(403, false, 'Requests must come from this website.');
}

// ---- Parse body (JSON or form-encoded) --------------------------------------------------
if ($IS_JSON) {
    $raw = file_get_contents('php://input', false, null, 0, 20000);
    $data = json_decode($raw ?: '', true);
    if (!is_array($data)) {
        finish(400, false, 'Invalid request.');
    }
} else {
    $data = $_POST;
}

foreach (['name', 'phone', 'email', 'service', 'message', 'hp_field_x'] as $key) {
    if (isset($data[$key]) && !is_valid_utf8($data[$key])) {
        finish(400, false, 'Invalid characters in the form.');
    }
}

// ---- Spam checks ---------------------------------------------------------------------
$honeypot = isset($data['hp_field_x']) && is_string($data['hp_field_x']) ? trim($data['hp_field_x']) : '';
if ($honeypot !== '') {
    // Pretend success so bots learn nothing.
    finish(200, true);
}
// Fill-time check only when the client measured it (JS submissions). Native posts skip it.
if (array_key_exists('elapsed_ms', $data)) {
    $elapsed = (int) $data['elapsed_ms'];
    if ($elapsed < $MIN_FILL_MS) {
        finish(400, false, 'The form was submitted too quickly. Please try again.');
    }
}

if (rate_limited($_SERVER['REMOTE_ADDR'] ?? 'unknown', $RATE_LIMIT_MAX, $RATE_LIMIT_WINDOW)) {
    finish(429, false, 'Too many messages from your connection. Please try again in a few minutes or call us.');
}

// ---- Validate ----------------------------------------------------------------------------
$name = clean_line($data['name'] ?? '', 100);
$phone = clean_line($data['phone'] ?? '', 30);
$email = clean_line($data['email'] ?? '', 150);
$service = clean_line($data['service'] ?? '', 80);
$message = clean_text($data['message'] ?? '', 5000);

$allowedServices = [
    'GST Filing & Registration',
    'Income Tax Returns',
    'Statutory Audit',
    'Company Registration',
    'Tax Compliance & Advisory',
    'Custom Software / App',
    'Other Query',
];

$errors = [];
if ((function_exists('mb_strlen') ? mb_strlen($name) : strlen($name)) < 2) {
    $errors[] = 'name';
}
$digits = preg_replace('/\D+/', '', $phone) ?? '';
if (strlen($digits) < 10 || strlen($digits) > 13) {
    $errors[] = 'phone';
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = 'email';
}
if (!in_array($service, $allowedServices, true)) {
    $errors[] = 'service';
}
if ((function_exists('mb_strlen') ? mb_strlen($message) : strlen($message)) < 10) {
    $errors[] = 'message';
}
if ($errors) {
    finish(422, false, 'Please check these fields: ' . implode(', ', $errors) . '.', ['fields' => $errors]);
}
$urlCount = preg_match_all('~(?:https?://|www\.)~i', $message);
if ($urlCount !== false && $urlCount > $MAX_URLS) {
    finish(422, false, 'Please include no more than ' . $MAX_URLS . ' links in your message.');
}

// ---- Send ------------------------------------------------------------------------------
$subjectText = 'New enquiry: ' . $service . ' - ' . $name;
$subject = function_exists('mb_encode_mimeheader')
    ? mb_encode_mimeheader($subjectText, 'UTF-8', 'B', "\r\n")
    : $subjectText;

$body = "New enquiry from the Cosomtax website\n"
    . "----------------------------------------\n"
    . "Name:    {$name}\n"
    . "Phone:   {$phone}\n"
    . "Email:   {$email}\n"
    . "Service: {$service}\n\n"
    . "Message:\n{$message}\n\n"
    . "----------------------------------------\n"
    . 'Sent: ' . gmdate('Y-m-d H:i:s') . " UTC\n"
    . 'IP: ' . ($_SERVER['REMOTE_ADDR'] ?? 'unknown') . "\n";

$fromName = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($FROM_NAME, 'UTF-8', 'B') : $FROM_NAME;
$headers = [
    'From: ' . $fromName . ' <' . $FROM_EMAIL . '>',
    'Reply-To: ' . $email,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
    'X-Mailer: PHP/' . phpversion(),
];

$sent = @mail($RECIPIENT_EMAIL, $subject, $body, implode("\r\n", $headers), '-f' . $FROM_EMAIL);
if (!$sent) {
    // Some hosts reject the -f parameter; retry without it.
    $sent = @mail($RECIPIENT_EMAIL, $subject, $body, implode("\r\n", $headers));
}

if ($sent) {
    finish(200, true);
}
finish(500, false, 'We could not send your message right now.');
