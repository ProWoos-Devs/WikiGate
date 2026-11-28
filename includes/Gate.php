<?php
/**
 * WikiGate: a browser check for anonymous page views during a crawler storm.
 *
 * This file has no MediaWiki dependencies on purpose. It can be loaded from the
 * top of LocalSettings.php so that a refused request never pays for the rest of
 * the MediaWiki bootstrap. When it is not loaded early, the extension runs it
 * from its registration callback.
 *
 * @license GPL-2.0-or-later
 */

namespace MediaWiki\Extension\WikiGate;

class Gate {
	public const DEFAULTS = [
		'mode' => 'observe',
		'secret' => null,
		'always' => false,
		'stateFile' => null,
		'stateMaxAge' => 180,
		'loadThreshold' => 0,
		'passLifetime' => 86400,
		'bindIp' => true,
		'cookieName' => 'wikigate_pass',
		'allowIps' => [ '127.0.0.1', '::1' ],
		'rangesFile' => null,
		'clientIpHeader' => null,
		'testIps' => [],
		'status' => 200,
		'formPerMinute' => 30,
		'logFile' => null,
		'lang' => 'en',
		'messages' => [],
	];

	/** Low bits of the hash that must be zero. About 4,000 hashes in the browser. */
	private const WORK_MASK = 0xFFF;
	private const FORM_MIN_AGE = 2;
	private const FORM_MAX_AGE = 600;

	private const TEXTS = [
		'en' => [
			'title' => 'Checking your browser',
			'checking' => 'This wiki is receiving an unusual amount of automated traffic. Your browser is being checked and the page will open in a moment.',
			'continue' => 'If the page does not open by itself, use the button.',
			'button' => 'Continue to the page',
			'cookies' => 'The check could not be completed. Please allow cookies for this site and reload the page.',
			'busy' => 'Too many readers are using the button right now. Please try again in a minute.',
		],
		'es' => [
			'title' => 'Comprobando el navegador',
			'checking' => 'Este wiki está recibiendo una cantidad inusual de tráfico automático. Se está comprobando tu navegador y la página se abrirá en un momento.',
			'continue' => 'Si la página no se abre sola, usa el botón.',
			'button' => 'Continuar a la página',
			'cookies' => 'No se ha podido completar la comprobación. Permite las cookies de este sitio y recarga la página.',
			'busy' => 'Demasiados lectores están usando el botón ahora mismo. Inténtalo de nuevo en un minuto.',
		],
	];

	/** @var array|null Configuration of the run, null until run() is called */
	private static $config = null;

	private array $c;
	private array $server;
	private int $now;
	private float $started;

	public static function hasRun(): bool {
		return self::$config !== null;
	}

	/** Configuration of the gate that ran, with defaults applied. */
	public static function config(): array {
		return self::$config ?? self::DEFAULTS;
	}

	/**
	 * Entry point. Returns normally when the request may continue, and ends the
	 * request itself after sending a challenge.
	 */
	public static function run( array $config ): void {
		if ( self::$config !== null ) {
			return;
		}
		self::$config = $config + self::DEFAULTS;
		if ( PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg' ) {
			return;
		}
		$gate = new self( self::$config, $_SERVER, time() );
		$action = $gate->decide( $_GET, $_POST, $_COOKIE );
		if ( $action !== null ) {
			$gate->send( $action );
			exit;
		}
	}

	public function __construct( array $config, array $server, int $now ) {
		$this->c = $config + self::DEFAULTS;
		$this->server = $server;
		$this->now = $now;
		$this->started = microtime( true );
	}

	/**
	 * Decide what to do with a request.
	 *
	 * @return array|null Null to let the request continue, otherwise the response
	 *   to send: [ 'type' => 'challenge'|'redirect', ... ]
	 */
	public function decide( array $get, array $post, array $cookies ): ?array {
		$mode = $this->c['mode'];
		if ( $mode !== 'observe' && $mode !== 'enforce' ) {
			return null;
		}
		if ( $mode === 'enforce' && !$this->usableSecret() ) {
			// Never lock readers out because of a missing secret.
			return null;
		}
		$method = $this->server['REQUEST_METHOD'] ?? '';
		$script = basename( $this->server['SCRIPT_NAME'] ?? $this->server['SCRIPT_FILENAME'] ?? '' );
		if ( $script !== 'index.php' ) {
			return null;
		}
		if ( $method === 'GET' && isset( $get['wikigate_js'] ) && $mode === 'enforce' ) {
			$this->log( 'script', 'check' );
			return [ 'type' => 'script', 'token' => (string)$get['wikigate_js'], 'ip' => $this->clientIp() ];
		}
		if ( $method === 'POST' && isset( $post['wikigate_form'] ) && $mode === 'enforce' ) {
			return $this->form( (string)$post['wikigate_form'] );
		}
		if ( $method !== 'GET' && $method !== 'HEAD' ) {
			return null;
		}
		if ( ( $get['action'] ?? 'view' ) !== 'view' ) {
			return null;
		}
		foreach ( [ 'diff', 'oldid', 'feed', 'printable', 'veaction' ] as $key ) {
			if ( isset( $get[$key] ) ) {
				return null;
			}
		}
		$ip = $this->clientIp();
		$trigger = $this->trigger( $ip );
		if ( $trigger === null ) {
			return null;
		}
		$pass = $this->validPass( (string)( $cookies[$this->c['cookieName']] ?? '' ), $ip );
		if ( $pass !== null ) {
			$fresh = $this->now - ( $pass['exp'] - (int)$this->c['passLifetime'] ) < 60;
			$this->log( 'pass', $trigger, [ 'via' => 'cookie', 'kind' => $pass['kind'] ] + ( $fresh ? [ 'fresh' => 1 ] : [] ) );
			return null;
		}
		if ( $trigger === 'test' ) {
			// A test address is there to see the check, so its exemptions are skipped.
		} elseif ( self::ipInList( $ip, $this->c['allowIps'] ) ) {
			$this->log( 'pass', $trigger, [ 'via' => 'allow' ] );
			return null;
		}
		$crawler = $trigger === 'test' ? null : $this->crawler( $ip );
		if ( $crawler !== null ) {
			$this->log( 'pass', $trigger, [ 'via' => 'crawler', 'crawler' => $crawler ] );
			return null;
		}
		if ( $mode === 'observe' ) {
			$this->log( 'would_challenge', $trigger );
			return null;
		}
		$this->log( 'challenge', $trigger );
		return [ 'type' => 'challenge', 'head' => $method === 'HEAD', 'ip' => $ip ];
	}

	/** The no-JavaScript button was pressed. */
	private function form( string $token ): array {
		$ip = $this->clientIp();
		$parts = explode( '.', $token );
		$age = count( $parts ) === 4 ? $this->now - (int)$parts[1] : -1;
		if ( count( $parts ) !== 4 || $parts[0] !== 'f'
			|| !hash_equals( $this->mac( 'form', $parts[1], $parts[2], $ip ), $parts[3] )
			|| $age < self::FORM_MIN_AGE || $age > self::FORM_MAX_AGE
		) {
			$this->log( 'challenge', 'form', [ 'form' => 'invalid' ] );
			return [ 'type' => 'challenge', 'head' => false, 'ip' => $ip ];
		}
		$limit = (int)$this->c['formPerMinute'];
		if ( $limit > 0 && function_exists( 'apcu_inc' ) && function_exists( 'apcu_enabled' ) && apcu_enabled() ) {
			$key = 'wikigate:form:' . intdiv( $this->now, 60 );
			apcu_add( $key, 0, 120 );
			if ( apcu_inc( $key ) > $limit ) {
				$this->log( 'challenge', 'form', [ 'form' => 'busy' ] );
				return [ 'type' => 'challenge', 'head' => false, 'ip' => $ip, 'busy' => true ];
			}
		}
		$this->log( 'pass', 'form', [ 'via' => 'form' ] );
		return [
			'type' => 'redirect',
			'cookie' => $this->issue( 'f', $ip ),
			'location' => $this->server['REQUEST_URI'] ?? '/',
		];
	}

	/** Name of the active storm trigger, or null in calm weather. */
	private function trigger( string $ip ): ?string {
		if ( $this->c['testIps'] && self::ipInList( $ip, $this->c['testIps'] ) ) {
			return 'test';
		}
		if ( $this->c['always'] ) {
			return 'always';
		}
		$file = $this->c['stateFile'];
		if ( is_string( $file ) && $file !== '' ) {
			$raw = @file_get_contents( $file, false, null, 0, 4096 );
			$data = $raw === false ? null : json_decode( $raw, true );
			if ( is_array( $data ) && ( $data['state'] ?? null ) === 'storm' && is_int( $data['through'] ?? null )
				&& $data['through'] <= $this->now + 60
				&& $this->now - $data['through'] < (int)$this->c['stateMaxAge']
			) {
				return 'state';
			}
		}
		$threshold = (float)$this->c['loadThreshold'];
		if ( $threshold > 0 && function_exists( 'sys_getloadavg' ) ) {
			$load = @sys_getloadavg();
			if ( is_array( $load ) && max( $load[0], $load[1] ) >= $threshold ) {
				return 'load';
			}
		}
		return null;
	}

	private function usableSecret(): bool {
		return is_string( $this->c['secret'] ) && strlen( $this->c['secret'] ) >= 16;
	}

	public function clientIp(): string {
		$header = $this->c['clientIpHeader'];
		$ip = is_string( $header ) && !empty( $this->server[$header] )
			? trim( explode( ',', (string)$this->server[$header] )[0] )
			: (string)( $this->server['REMOTE_ADDR'] ?? '' );
		return @inet_pton( $ip ) === false ? '' : $ip;
	}

	/** Network part a pass is bound to: /16 for IPv4, /48 for IPv6. */
	private function network( string $ip ): string {
		if ( !$this->c['bindIp'] ) {
			return '';
		}
		$bin = @inet_pton( $ip );
		if ( $bin === false ) {
			return '';
		}
		return bin2hex( substr( $bin, 0, strlen( $bin ) === 4 ? 2 : 6 ) );
	}

	private function mac( string $kind, string $a, string $b, string $ip ): string {
		return substr( hash_hmac( 'sha256', "$kind|$a|$b|" . $this->network( $ip ), (string)$this->c['secret'] ), 0, 32 );
	}

	/** A pass issued by the server itself (form button, logged-in user). */
	public function issue( string $kind, string $ip ): string {
		$exp = (string)( $this->now + (int)$this->c['passLifetime'] );
		$nonce = bin2hex( random_bytes( 8 ) );
		return "$kind.$exp.$nonce.0." . $this->mac( $kind, $exp, $nonce, $ip );
	}

	/**
	 * @return array|null [ 'kind' => j|f|u, 'exp' => int ] for a valid pass
	 */
	public function validPass( string $cookie, string $ip ): ?array {
		if ( $cookie === '' || strlen( $cookie ) > 128 || !$this->usableSecret() ) {
			return null;
		}
		$p = explode( '.', $cookie );
		if ( count( $p ) !== 5 || !in_array( $p[0], [ 'j', 'f', 'u' ], true )
			|| !ctype_digit( $p[1] ) || !ctype_xdigit( $p[2] ) || !ctype_digit( $p[3] )
		) {
			return null;
		}
		$exp = (int)$p[1];
		if ( $exp <= $this->now || $exp > $this->now + (int)$this->c['passLifetime'] + 60 ) {
			return null;
		}
		if ( !hash_equals( $this->mac( $p[0], $p[1], $p[2], $ip ), $p[4] ) ) {
			return null;
		}
		if ( $p[0] === 'j' && ( hexdec( hash( 'fnv1a32', $p[2] . ':' . $p[3] ) ) & self::WORK_MASK ) !== 0 ) {
			return null;
		}
		return [ 'kind' => $p[0], 'exp' => $exp ];
	}

	private function crawler( string $ip ): ?string {
		$file = $this->c['rangesFile'];
		if ( !is_string( $file ) || $file === '' || $ip === '' ) {
			return null;
		}
		$raw = @file_get_contents( $file );
		$data = $raw === false ? null : json_decode( $raw, true );
		if ( !is_array( $data ) || !is_array( $data['ranges'] ?? null ) ) {
			return null;
		}
		foreach ( $data['ranges'] as $row ) {
			if ( is_array( $row ) && isset( $row[0], $row[1] ) && self::ipInCidr( $ip, (string)$row[0] ) ) {
				return (string)$row[1];
			}
		}
		return null;
	}

	public static function ipInList( string $ip, array $list ): bool {
		foreach ( $list as $cidr ) {
			if ( self::ipInCidr( $ip, (string)$cidr ) ) {
				return true;
			}
		}
		return false;
	}

	public static function ipInCidr( string $ip, string $cidr ): bool {
		[ $net, $bits ] = array_pad( explode( '/', $cidr, 2 ), 2, null );
		$a = @inet_pton( $ip );
		$b = @inet_pton( (string)$net );
		if ( $a === false || $b === false || strlen( $a ) !== strlen( $b ) ) {
			return false;
		}
		$max = strlen( $a ) * 8;
		$bits = $bits === null ? $max : (int)$bits;
		if ( $bits < 0 || $bits > $max ) {
			return false;
		}
		$bytes = intdiv( $bits, 8 );
		if ( $bytes && substr( $a, 0, $bytes ) !== substr( $b, 0, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( $rest === 0 ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
		return ( ord( $a[$bytes] ) & $mask ) === ( ord( $b[$bytes] ) & $mask );
	}

	private function log( string $decision, string $trigger, array $extra = [] ): void {
		$file = $this->c['logFile'];
		if ( !is_string( $file ) || $file === '' ) {
			return;
		}
		$row = [ 'at' => $this->now, 'mode' => $this->c['mode'], 'decision' => $decision, 'trigger' => $trigger ]
			+ $extra + [ 'us' => (int)round( ( microtime( true ) - $this->started ) * 1e6 ) ];
		// No addresses, URLs or cookie values are written.
		@error_log( json_encode( $row ) . "\n", 3, $file );
	}

	private function text( string $key ): string {
		$texts = self::TEXTS[$this->c['lang']] ?? self::TEXTS[ explode( '-', (string)$this->c['lang'] )[0] ] ?? self::TEXTS['en'];
		return (string)( $this->c['messages'][$key] ?? $texts[$key] ?? self::TEXTS['en'][$key] );
	}

	/** Send the response chosen by decide(). */
	public function send( array $action ): void {
		while ( ob_get_level() > 0 ) {
			ob_end_clean();
		}
		// Neither the browser nor a page cache in front of PHP may keep these responses.
		header( 'Cache-Control: no-store, private, max-age=0' );
		header( 'X-Accel-Expires: 0' );
		header( 'X-Robots-Tag: noindex' );
		header( 'Vary: Cookie' );
		$https = ( $this->server['HTTPS'] ?? '' ) === 'on' || ( $this->server['HTTP_X_FORWARDED_PROTO'] ?? '' ) === 'https'
			|| ( $this->server['SERVER_PORT'] ?? '' ) === '443';
		if ( $action['type'] === 'redirect' ) {
			setcookie( $this->c['cookieName'], $action['cookie'], [
				'expires' => $this->now + (int)$this->c['passLifetime'], 'path' => '/',
				'secure' => $https, 'httponly' => true, 'samesite' => 'Lax',
			] );
			// Only a local path is ever used as the target.
			$location = '/' . ltrim( preg_replace( '/[\r\n]/', '', (string)$action['location'] ), '/' );
			header( 'Location: ' . $location, true, 303 );
			return;
		}
		if ( $action['type'] === 'script' ) {
			header( 'Content-Type: application/javascript; charset=UTF-8' );
			echo $this->script( $action['token'], $action['ip'], $https );
			return;
		}
		http_response_code( (int)$this->c['status'] );
		header( 'Content-Type: text/html; charset=UTF-8' );
		if ( $action['head'] ) {
			return;
		}
		echo $this->page( $action['ip'], $https, !empty( $action['busy'] ) );
	}

	/** The script that completes the check. Requested by the check page. */
	public function script( string $token, string $ip, bool $https ): string {
		[ $exp, $nonce ] = array_pad( explode( '.', $token, 2 ), 2, '' );
		if ( !ctype_digit( $exp ) || !ctype_xdigit( $nonce ) || strlen( $nonce ) !== 16
			|| (int)$exp <= $this->now || (int)$exp > $this->now + (int)$this->c['passLifetime'] + 60
		) {
			return '/* expired */';
		}
		$c = json_encode( [
			'n' => $this->c['cookieName'], 'e' => $exp, 'o' => $nonce,
			'm' => $this->mac( 'j', $exp, $nonce, $ip ), 'k' => self::WORK_MASK,
			'a' => (int)$this->c['passLifetime'], 's' => $https,
		] );
		return <<<JS
(function(c){
var tries=0;try{tries=+sessionStorage.getItem('wikigate')||0;sessionStorage.setItem('wikigate',tries+1);}catch(e){}
function fail(){document.getElementById('wikigate-cookies').hidden=false;}
if(tries>2||!navigator.cookieEnabled){fail();return;}
function h(s){var x=0x811c9dc5;for(var i=0;i<s.length;i++){x^=s.charCodeAt(i);x=Math.imul(x,0x01000193)>>>0;}return x;}
for(var i=0;i<5000000;i++){if((h(c.o+':'+i)&c.k)===0){
document.cookie=c.n+'=j.'+c.e+'.'+c.o+'.'+i+'.'+c.m+'; path=/; max-age='+c.a+'; SameSite=Lax'+(c.s?'; Secure':'');
if(document.cookie.indexOf(c.n+'=')===-1){fail();return;}
location.reload();return;}}
fail();
})($c);
JS;
	}

	public function page( string $ip, bool $https, bool $busy ): string {
		$exp = (string)( $this->now + (int)$this->c['passLifetime'] );
		$nonce = bin2hex( random_bytes( 8 ) );
		// The signature of the pass is only handed out with the script, so a client
		// that runs inline code but never downloads scripts cannot build a pass.
		$src = ( $this->server['SCRIPT_NAME'] ?? '/index.php' ) . "?wikigate_js=$exp.$nonce";
		$issued = (string)$this->now;
		$form = "f.$issued.$nonce." . $this->mac( 'form', $issued, $nonce, $ip );
		$h = static fn ( string $s ): string => htmlspecialchars( $s, ENT_QUOTES, 'UTF-8' );
		$lang = $h( (string)$this->c['lang'] );
		$note = $busy ? '<p role="alert"><strong>' . $h( $this->text( 'busy' ) ) . '</strong></p>' : '';
		return <<<HTML
<!DOCTYPE html>
<html lang="$lang">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{$h( $this->text( 'title' ) )}</title>
<style>
body{font-family:system-ui,sans-serif;max-width:34em;margin:15vh auto;padding:0 1em;line-height:1.5;color:#202122;background:#fff}
button{font:inherit;padding:.5em 1em;cursor:pointer}
@media (prefers-color-scheme:dark){body{color:#eaecf0;background:#101418}}
</style>
</head>
<body>
<main>
<h1>{$h( $this->text( 'title' ) )}</h1>
$note
<p id="wikigate-status">{$h( $this->text( 'checking' ) )}</p>
<p id="wikigate-cookies" role="alert" hidden>{$h( $this->text( 'cookies' ) )}</p>
<form method="post" action="">
<p>{$h( $this->text( 'continue' ) )}</p>
<input type="hidden" name="wikigate_form" value="{$h( $form )}">
<button type="submit">{$h( $this->text( 'button' ) )}</button>
</form>
</main>
<script src="{$h( $src )}" async></script>
</body>
</html>
HTML;
	}
}
