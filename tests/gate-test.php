<?php
// Plain PHP checks for the gate logic. Run with: php tests/gate-test.php
use MediaWiki\Extension\WikiGate\Gate;

require __DIR__ . '/../includes/Gate.php';

$fails = 0;
function check( string $name, bool $ok ): void {
	global $fails;
	echo ( $ok ? 'ok   ' : 'FAIL ' ) . $name . "\n";
	$fails += $ok ? 0 : 1;
}
function solve( string $page, ?Gate $gate = null, string $ip = '203.0.113.9' ): string {
	global $base;
	preg_match( '/wikigate_js=([0-9]+\.[0-9a-f]+)"/', $page, $t );
	$gate ??= new Gate( $base, [], 1800000000 );
	preg_match( '/\}\)\((\{.*\})\);/', $gate->script( $t[1], $ip, false ), $m );
	$c = json_decode( $m[1], true );
	for ( $i = 0; ; $i++ ) {
		if ( ( hexdec( hash( 'fnv1a32', $c['o'] . ':' . $i ) ) & $c['k'] ) === 0 ) {
			return "j.{$c['e']}.{$c['o']}.$i.{$c['m']}";
		}
	}
}
function page( Gate $gate, array $action ): string {
	return $gate->page( $action['ip'], false, false );
}

$tmp = sys_get_temp_dir() . '/wikigate-test-' . getmypid();
mkdir( $tmp );
$log = "$tmp/log";
$base = [ 'mode' => 'enforce', 'secret' => str_repeat( 's', 32 ), 'always' => true, 'logFile' => $log,
	'allowIps' => [ '127.0.0.1', '10.0.0.0/8' ], 'rangesFile' => "$tmp/ranges.json" ];
file_put_contents( "$tmp/ranges.json", json_encode( [ 'ranges' => [ [ '66.249.64.0/19', 'google' ], [ '2001:4860:4801::/48', 'google' ] ] ] ) );
$now = 1800000000;
$srv = static fn ( string $ip, string $method = 'GET', string $script = '/index.php' ) =>
	[ 'REQUEST_METHOD' => $method, 'SCRIPT_NAME' => $script, 'REMOTE_ADDR' => $ip, 'REQUEST_URI' => '/wiki/Page' ];
$gate = static fn ( array $over, array $server, int $t = 1800000000 ) => new Gate( $over + $base, $server, $t );

check( 'cidr v4', Gate::ipInCidr( '66.249.79.1', '66.249.64.0/19' ) && !Gate::ipInCidr( '66.249.96.1', '66.249.64.0/19' ) );
check( 'cidr v6', Gate::ipInCidr( '2001:4860:4801:12::1', '2001:4860:4801::/48' ) && !Gate::ipInCidr( '2001:4860:4802::1', '2001:4860:4801::/48' ) );
check( 'cidr mixed families', !Gate::ipInCidr( '::1', '127.0.0.0/8' ) );
check( 'cidr odd prefix', Gate::ipInCidr( '10.1.2.130', '10.1.2.128/25' ) && !Gate::ipInCidr( '10.1.2.120', '10.1.2.128/25' ) );

$g = $gate( [], $srv( '203.0.113.9' ) );
$a = $g->decide( [ 'title' => 'Page' ], [], [] );
check( 'anonymous view is challenged', ( $a['type'] ?? '' ) === 'challenge' );
$html = page( $g, $a );
check( 'page has form and script', str_contains( $html, 'wikigate_form' ) && str_contains( $html, 'wikigate_js=' ) && !str_contains( $html, hash_hmac( 'sha256', 'x', 'y' ) ) );
$cookie = solve( $html );
check( 'solved pass is accepted', $gate( [], $srv( '203.0.113.200' ) )->decide( [], [], [ 'wikigate_pass' => $cookie ] ) === null );
check( 'pass from another network is refused', $gate( [], $srv( '198.51.100.1' ) )->decide( [], [], [ 'wikigate_pass' => $cookie ] ) !== null );
check( 'pass without binding travels', ( function () use ( $gate, $srv ) {
	$g = $gate( [ 'bindIp' => false ], $srv( '203.0.113.9' ) );
	$c = solve( page( $g, $g->decide( [], [], [] ) ), $g );
	return $gate( [ 'bindIp' => false ], $srv( '198.51.100.1' ) )->decide( [], [], [ 'wikigate_pass' => $c ] ) === null;
} )() );
check( 'expired pass is refused', $gate( [], $srv( '203.0.113.9' ), $now + 86401 )->decide( [], [], [ 'wikigate_pass' => $cookie ] ) !== null );
$p = explode( '.', $cookie );
$bad = $p; $bad[3] = (string)( (int)$p[3] + 1 );
check( 'wrong work is refused', $gate( [], $srv( '203.0.113.9' ) )->decide( [], [], [ 'wikigate_pass' => implode( '.', $bad ) ] ) !== null );
$bad = $p; $bad[1] = (string)( (int)$p[1] + 5 );
check( 'altered expiry is refused', $gate( [], $srv( '203.0.113.9' ) )->decide( [], [], [ 'wikigate_pass' => implode( '.', $bad ) ] ) !== null );
$bad = $p; $bad[0] = 'u'; $bad[3] = '0';
check( 'kind cannot be swapped', $gate( [], $srv( '203.0.113.9' ) )->decide( [], [], [ 'wikigate_pass' => implode( '.', $bad ) ] ) !== null );
check( 'other secret refuses', $gate( [ 'secret' => str_repeat( 'x', 32 ) ], $srv( '203.0.113.9' ) )->decide( [], [], [ 'wikigate_pass' => $cookie ] ) !== null );

check( 'allow list passes', $gate( [], $srv( '10.9.9.9' ) )->decide( [], [], [] ) === null );
check( 'crawler range passes', $gate( [], $srv( '66.249.70.5' ) )->decide( [], [], [] ) === null );
check( 'calm passes', $gate( [ 'always' => false ], $srv( '203.0.113.9' ) )->decide( [], [], [] ) === null );
check( 'observe passes', $gate( [ 'mode' => 'observe' ], $srv( '203.0.113.9' ) )->decide( [], [], [] ) === null );
check( 'off passes', $gate( [ 'mode' => 'off' ], $srv( '203.0.113.9' ) )->decide( [], [], [] ) === null );
check( 'missing secret fails open', $gate( [ 'secret' => null ], $srv( '203.0.113.9' ) )->decide( [], [], [] ) === null );
check( 'edit is not gated', $gate( [], $srv( '203.0.113.9' ) )->decide( [ 'action' => 'edit' ], [], [] ) === null );
check( 'api is not gated', $gate( [], $srv( '203.0.113.9', 'GET', '/api.php' ) )->decide( [], [], [] ) === null );
check( 'plain POST is not gated', $gate( [], $srv( '203.0.113.9', 'POST' ) )->decide( [], [ 'wpSave' => 1 ], [] ) === null );
check( 'test address sees a storm', $gate( [ 'always' => false, 'testIps' => [ '203.0.113.9' ] ], $srv( '203.0.113.9' ) )->decide( [], [], [] ) !== null );

check( 'test address is checked even when allowed', $gate( [ 'always' => false, 'testIps' => [ '10.9.9.9' ] ], $srv( '10.9.9.9' ) )->decide( [], [], [] ) !== null );

$g = $gate( [], $srv( '203.0.113.9' ) );
$a = $g->decide( [ 'wikigate_js' => '1800086400.0123456789abcdef' ], [], [] );
check( 'script request is answered', ( $a['type'] ?? '' ) === 'script' && str_contains( $g->script( $a['token'], $a['ip'], false ), 'document.cookie' ) );
check( 'script with a far expiry is refused', $g->script( '1900000000.0123456789abcdef', '203.0.113.9', false ) === '/* expired */' );
check( 'script with a bad nonce is refused', $g->script( '1800086400.zz', '203.0.113.9', false ) === '/* expired */' );
check( 'page does not carry the signature', !preg_match( '/[0-9a-f]{32}"?\}/', preg_replace( '/name="wikigate_form" value="[^"]+"/', '', $html ) ) );

// State file
$state = "$tmp/state.json";
$st = static fn ( $s, $through ) => file_put_contents( $state, json_encode( [ 'state' => $s, 'through' => $through ] ) );
$sg = static fn () => $gate( [ 'always' => false, 'stateFile' => $state ], $srv( '203.0.113.9' ) )->decide( [], [], [] );
$st( 'storm', $now - 30 ); check( 'fresh storm state challenges', $sg() !== null );
$st( 'storm', $now - 200 ); check( 'stale storm state passes', $sg() === null );
$st( 'storm', $now + 600 ); check( 'future state passes', $sg() === null );
$st( 'calm', $now - 30 ); check( 'calm state passes', $sg() === null );
file_put_contents( $state, '{' ); check( 'broken state passes', $sg() === null );
unlink( $state ); check( 'missing state passes', $sg() === null );
check( 'load trigger', $gate( [ 'always' => false, 'loadThreshold' => 0.0001 ], $srv( '203.0.113.9' ) )->decide( [], [], [] ) !== null
	&& $gate( [ 'always' => false, 'loadThreshold' => 100000 ], $srv( '203.0.113.9' ) )->decide( [], [], [] ) === null );

// Form
preg_match( '/name="wikigate_form" value="([^"]+)"/', $html, $m );
$post = static fn ( int $t, string $token, string $ip = '203.0.113.9' ) => $gate( [ 'formPerMinute' => 0 ], $srv( $ip, 'POST' ), $t )->decide( [], [ 'wikigate_form' => $token ], [] );
check( 'form pressed at once is refused', $post( $now, $m[1] )['type'] === 'challenge' );
$r = $post( $now + 5, $m[1] );
check( 'form pressed after a moment redirects', $r['type'] === 'redirect' && $r['location'] === '/wiki/Page' );
check( 'form pass is accepted', $gate( [], $srv( '203.0.113.9' ), $now + 6 )->decide( [], [], [ 'wikigate_pass' => $r['cookie'] ] ) === null );
check( 'old form is refused', $post( $now + 700, $m[1] )['type'] === 'challenge' );
check( 'form from another network is refused', $post( $now + 5, $m[1], '198.51.100.1' )['type'] === 'challenge' );
check( 'forged form is refused', $post( $now + 5, 'f.' . $now . '.abcd.' . str_repeat( '0', 32 ) )['type'] === 'challenge' );

$rows = array_map( 'json_decode', file( $log ) );
check( 'log has decisions and no addresses', count( $rows ) > 20 && !str_contains( file_get_contents( $log ), '203.0.113' ) );

array_map( 'unlink', glob( "$tmp/*" ) ); rmdir( $tmp );
echo $fails ? "$fails failed\n" : "all passed\n";
exit( $fails ? 1 : 0 );
