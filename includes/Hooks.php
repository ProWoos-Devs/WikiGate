<?php
/**
 * @license GPL-2.0-or-later
 */

namespace MediaWiki\Extension\WikiGate;

use MediaWiki\Hook\BeforeInitializeHook;

class Hooks implements BeforeInitializeHook {

	/** Map of $wgWikiGate* settings to Gate configuration keys. */
	private const SETTINGS = [
		'Mode' => 'mode', 'Secret' => 'secret', 'Always' => 'always', 'StateFile' => 'stateFile',
		'StateMaxAge' => 'stateMaxAge', 'LoadThreshold' => 'loadThreshold',
		'PassLifetime' => 'passLifetime', 'BindIp' => 'bindIp', 'CookieName' => 'cookieName',
		'AllowIps' => 'allowIps', 'RangesFile' => 'rangesFile', 'ClientIpHeader' => 'clientIpHeader',
		'TestIps' => 'testIps', 'Status' => 'status', 'FormPerMinute' => 'formPerMinute',
		'LogFile' => 'logFile', 'Lang' => 'lang', 'Messages' => 'messages',
	];

	/** Gate configuration built from the $wgWikiGate* settings. */
	public static function configFromGlobals(): array {
		$config = [];
		foreach ( self::SETTINGS as $setting => $key ) {
			if ( array_key_exists( "wgWikiGate$setting", $GLOBALS ) ) {
				$config[$key] = $GLOBALS["wgWikiGate$setting"];
			}
		}
		if ( ( $config['secret'] ?? null ) === null && !empty( $GLOBALS['wgSecretKey'] ) ) {
			$config['secret'] = hash_hmac( 'sha256', 'WikiGate pass', (string)$GLOBALS['wgSecretKey'] );
		}
		if ( ( $config['lang'] ?? null ) === null ) {
			$config['lang'] = (string)( $GLOBALS['wgLanguageCode'] ?? 'en' );
		}
		return $config;
	}

	/**
	 * Runs the gate when LocalSettings.php did not already run it early.
	 */
	public static function onRegistration(): void {
		if ( !Gate::hasRun() && !defined( 'MW_PHPUNIT_TEST' ) ) {
			Gate::run( self::configFromGlobals() );
		}
	}

	/**
	 * Logged-in users receive a pass, so they are not checked during a storm.
	 *
	 * @inheritDoc
	 */
	public function onBeforeInitialize( $title, $unused, $output, $user, $request, $mediaWikiEntryPoint ) {
		$config = Gate::config();
		if ( !Gate::hasRun() || $config['mode'] === 'off' || !$user->isRegistered() || headers_sent() ) {
			return;
		}
		$gate = new Gate( $config, $_SERVER, time() );
		$ip = $gate->clientIp();
		$current = (string)$request->getCookie( $config['cookieName'], '' );
		$pass = $gate->validPass( $current, $ip );
		// Renew once less than a quarter of the lifetime is left.
		if ( $pass !== null && $pass['exp'] - time() > (int)$config['passLifetime'] / 4 ) {
			return;
		}
		if ( !is_string( $config['secret'] ) || strlen( $config['secret'] ) < 16 ) {
			return;
		}
		$request->response()->setCookie( $config['cookieName'], $gate->issue( 'u', $ip ),
			time() + (int)$config['passLifetime'],
			[ 'prefix' => '', 'httpOnly' => true, 'sameSite' => 'Lax' ]
		);
	}
}
