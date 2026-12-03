<?php
/**
 * Regression test for the geo CIDR-cache include path (LFI hardening).
 *
 * Runs in a separate process because it defines WP_CONTENT_DIR (consumed by
 * CidrUpdater::get_cache_dir()) and includes real fixture files.
 *
 * @package LightweightPlugins\Firewall
 */

declare(strict_types=1);

namespace LightweightPlugins\Firewall\Tests\Unit\Geo;

use LightweightPlugins\Firewall\Geo\GeoDetector;
use PHPUnit\Framework\TestCase;

/**
 * @covers \LightweightPlugins\Firewall\Geo\GeoDetector
 */
final class GeoDetectorTest extends TestCase {

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_traversal_country_code_is_never_included(): void {
		$base = sys_get_temp_dir() . '/lwfw_geo_' . uniqid();
		$geo  = $base . '/cache/lw-firewall/geo/';
		mkdir( $geo, 0777, true );

		define( 'WP_CONTENT_DIR', $base );

		// A sentinel PHP file outside the geo cache dir, reachable via traversal.
		// If include() ever runs it, it flips a global and returns a match-all CIDR.
		file_put_contents(
			$base . '/pwned.php',
			"<?php \$GLOBALS['lw_test_lfi_ran'] = true; return array( '0.0.0.0/0' );\n"
		);

		// A legitimate cache file proving the include mechanism still works.
		file_put_contents( $geo . 'xx.php', "<?php return array( '1.2.3.4/32' );\n" );

		unset( $_SERVER['HTTP_CF_IPCOUNTRY'] );

		// Negative: the traversal code must be rejected before include().
		$blocked = GeoDetector::is_blocked( '1.2.3.4', array( '../../../pwned' ) );

		$this->assertFalse( $blocked, 'Traversal country code must not block.' );
		$this->assertArrayNotHasKey(
			'lw_test_lfi_ran',
			$GLOBALS,
			'The sentinel file was include()d — path traversal reached the sink.'
		);

		// Positive control: a valid code still loads its cache and matches.
		$this->assertTrue( GeoDetector::is_blocked( '1.2.3.4', array( 'XX' ) ) );

		// Cleanup.
		@unlink( $geo . 'xx.php' );
		@unlink( $base . '/pwned.php' );
		@rmdir( $geo );
		@rmdir( $base . '/cache/lw-firewall' );
		@rmdir( $base . '/cache' );
		@rmdir( $base );
	}

	/**
	 * #12: the log records which blocked country the visitor came from.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_blocked_country_names_the_matching_cidr_list(): void {
		$base = sys_get_temp_dir() . '/lwfw_geo_' . uniqid();
		$geo  = $base . '/cache/lw-firewall/geo/';
		mkdir( $geo, 0777, true );

		define( 'WP_CONTENT_DIR', $base );

		file_put_contents( $geo . 'cn.php', "<?php return array( '1.2.3.0/24' );\n" );
		file_put_contents( $geo . 'ru.php', "<?php return array( '5.6.7.0/24' );\n" );

		unset( $_SERVER['HTTP_CF_IPCOUNTRY'], $_SERVER['HTTP_CF_CONNECTING_IP'] );

		$result = array(
			GeoDetector::blocked_country( '5.6.7.8', array( 'CN', 'RU' ) ),
			GeoDetector::blocked_country( '9.9.9.9', array( 'CN', 'RU' ) ),
		);

		@unlink( $geo . 'cn.php' );
		@unlink( $geo . 'ru.php' );
		@rmdir( $geo );
		@rmdir( $base . '/cache/lw-firewall' );
		@rmdir( $base . '/cache' );
		@rmdir( $base );

		$this->assertSame( array( 'RU', '' ), $result );
	}

	/**
	 * #12: behind Cloudflare the country is the verified CF-IPCountry header.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_blocked_country_uses_the_cloudflare_header(): void {
		$_SERVER['REMOTE_ADDR']           = '173.245.48.1';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '203.0.113.9';
		$_SERVER['HTTP_CF_IPCOUNTRY']     = 'cn';

		$this->assertSame(
			array( 'CN', '' ),
			array(
				GeoDetector::blocked_country( '203.0.113.9', array( 'CN' ) ),
				GeoDetector::blocked_country( '203.0.113.9', array( 'RU' ) ),
			)
		);
	}
}
