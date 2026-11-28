<?php
/**
 * Downloads the address ranges that search engines publish for their crawlers
 * and writes them to the file named by $wgWikiGateRangesFile.
 *
 * Run it from cron, for example once a week:
 *   php maintenance/run.php WikiGate:updateCrawlerRanges
 *
 * @license GPL-2.0-or-later
 */

namespace MediaWiki\Extension\WikiGate\Maintenance;

use MediaWiki\MediaWikiServices;

// @codeCoverageIgnoreStart
$IP = getenv( 'MW_INSTALL_PATH' );
if ( $IP === false ) {
	$IP = __DIR__ . '/../../..';
}
require_once "$IP/maintenance/Maintenance.php";
// @codeCoverageIgnoreEnd

class UpdateCrawlerRanges extends \Maintenance {

	private const FEEDS = [
		'google' => 'https://developers.google.com/static/crawling/ipranges/common-crawlers.json',
		'bing' => 'https://www.bing.com/toolbox/bingbot.json',
		'apple' => 'https://search.developer.apple.com/applebot.json',
		'duckduckgo' => 'https://duckduckgo.com/duckduckbot.json',
	];

	public function __construct() {
		parent::__construct();
		$this->addDescription( 'Refresh the verified crawler ranges used by WikiGate' );
		$this->addOption( 'out', 'Output file. Defaults to $wgWikiGateRangesFile.', false, true );
		$this->requireExtension( 'WikiGate' );
	}

	public function execute() {
		$out = $this->getOption( 'out', $this->getConfig()->get( 'WikiGateRangesFile' ) );
		if ( !is_string( $out ) || $out === '' ) {
			$this->fatalError( 'Set $wgWikiGateRangesFile or pass --out.' );
		}
		$http = MediaWikiServices::getInstance()->getHttpRequestFactory();
		$ranges = [];
		foreach ( self::FEEDS as $name => $url ) {
			$body = $http->get( $url, [ 'timeout' => 20 ], __METHOD__ );
			$data = $body === null ? null : json_decode( $body, true );
			$count = 0;
			foreach ( $data['prefixes'] ?? [] as $prefix ) {
				$cidr = $prefix['ipv4Prefix'] ?? $prefix['ipv6Prefix'] ?? null;
				if ( !is_string( $cidr ) || !self::plausible( $cidr ) ) {
					$this->fatalError( "Unexpected range from $name. The previous file was kept." );
				}
				$ranges[] = [ $cidr, $name ];
				$count++;
			}
			if ( $count === 0 ) {
				// A feed that cannot be read must not shrink the list.
				$this->fatalError( "No ranges received from $name ($url). The previous file was kept." );
			}
			$this->output( "$name: $count ranges\n" );
		}
		$json = json_encode( [ 'updated' => time(), 'ranges' => $ranges ] ) . "\n";
		$tmp = $out . '.' . getmypid() . '.tmp';
		if ( file_put_contents( $tmp, $json ) !== strlen( $json ) || !rename( $tmp, $out ) ) {
			@unlink( $tmp );
			$this->fatalError( "Could not write $out." );
		}
		$this->output( 'Wrote ' . count( $ranges ) . " ranges to $out\n" );
	}

	/** A public network that is not absurdly wide. */
	private static function plausible( string $cidr ): bool {
		[ $net, $bits ] = array_pad( explode( '/', $cidr, 2 ), 2, '' );
		$bin = @inet_pton( $net );
		if ( $bin === false || !ctype_digit( $bits ) ) {
			return false;
		}
		$v4 = strlen( $bin ) === 4;
		if ( (int)$bits < ( $v4 ? 8 : 19 ) || (int)$bits > ( $v4 ? 32 : 128 ) ) {
			return false;
		}
		return filter_var( $net, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) !== false;
	}
}

// @codeCoverageIgnoreStart
$maintClass = UpdateCrawlerRanges::class;
require_once RUN_MAINTENANCE_IF_MAIN;
// @codeCoverageIgnoreEnd
