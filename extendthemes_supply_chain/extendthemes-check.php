<?php
/**
 * ExtendThemes notification-feed compromise (December 2026): read-only per-site check.
 *
 * Usage:  php extendthemes-check.php /path/to/wordpress [site-host]
 *   /path/to/wordpress  the folder that contains wp-load.php
 *                       (official image: /var/www/html; Bitnami: /opt/bitnami/wordpress;
 *                       Bedrock: <project>/web/wp)
 *   site-host           multisite only: the network's main domain, e.g. www.example.com
 *
 * Safety: WordPress is loaded with SHORTINIT, which stops before any plugin, must-use plugin
 * or theme code runs. The backdoor in mu-plugins/ is never executed and cannot hide anything
 * from this script. The script only reads: no writes to the database or the filesystem.
 * It needs the PHP CLI, not WP-CLI.
 *
 * Indicators come from the incident notice WordPress.org ships inside the fixed plugin
 * releases (security-incident-notice/class-wporg-security-incident-notice-2026-12.php),
 * plus the hidden-admin details reported by Ostorlab and GBHackers (marked "secondary").
 */

if ( PHP_SAPI !== 'cli' ) {
	exit( "Run from the command line.\n" );
}

$root = rtrim( $argv[1] ?? '', '/' );
if ( $root === '' || ! is_file( "$root/wp-load.php" ) ) {
	fwrite( STDERR, "Usage: php extendthemes-check.php /path/to/wordpress [site-host]\n(no wp-load.php found in '$root')\n" );
	exit( 2 );
}
$host = $argv[2] ?? 'localhost';
$_SERVER['HTTP_HOST']      = $_SERVER['HTTP_HOST'] ?? $host;
$_SERVER['SERVER_NAME']    = $_SERVER['SERVER_NAME'] ?? $host;
$_SERVER['REQUEST_URI']    = $_SERVER['REQUEST_URI'] ?? '/';
$_SERVER['REQUEST_METHOD'] = $_SERVER['REQUEST_METHOD'] ?? 'GET';

define( 'SHORTINIT', true );
require "$root/wp-load.php";

const ET_IOC_DOMAIN      = 'kiingxross.com';
const ET_IOC_PLUGIN_DIR  = 'wp-object-cache-ext';
const ET_IOC_MU_PREFIX   = 'class-wp-query-filter-';
const ET_IOC_EMAIL_HOSTS = array( 'gmail.com', 'outlook.com', 'yahoo.com', 'icloud.com' );
const ET_IOC_EXACT_EMAIL = 'handler24@wordpress.org';
const ET_HIDDEN_HOSTS    = array( 'wordpress.org', 'example.com', 'wp-mail.org', 'site-admin.net' ); // secondary
const ET_AFFECTED        = array(
	'kubio'                      => '2.9.5',
	'colibri-page-builder'       => '1.0.392',
	'mesmerize-companion'        => '1.6.179',
	'one-page-express-companion' => '1.6.55',
	'materialis-companion'       => '1.3.61',
	'siteleads'                  => '1.3.0',
	'iconvert-email-marketer'    => '1.2.1',
	'iconvert-promoter'          => '1.3.0',
);

global $wpdb;
$findings = array();
$out      = function ( $line = '' ) { echo $line, "\n"; };
$finding  = function ( $text ) use ( &$findings, $out ) { $findings[] = $text; $out( "  !! $text" ); };

// Directories, resolved the way WordPress does (WP_PLUGIN_DIR / WPMU_PLUGIN_DIR are defined
// after the point where SHORTINIT stops, so fall back to the defaults when wp-config is silent).
$content_dir = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
$plugin_dir  = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : $content_dir . '/plugins';
$mu_dir      = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : $content_dir . '/mu-plugins';

$out( '== ExtendThemes notification-feed compromise check (read-only)' );
$out( "WordPress root:  $root" );
$out( "Plugins:         $plugin_dir" );
$out( "Must-use:        $mu_dir" );
$out( 'Multisite:       ' . ( is_multisite() ? 'yes' : 'no' ) );
$out();

// 1. Affected plugins on disk, version read from each plugin's main file.
$out( '== 1. ExtendThemes plugins on disk' );
$seen = 0;
foreach ( ET_AFFECTED as $slug => $max ) {
	$dir = "$plugin_dir/$slug";
	if ( ! is_dir( $dir ) ) {
		continue;
	}
	$seen++;
	$version = null;
	foreach ( glob( "$dir/*.php" ) ?: array() as $file ) {
		$head = (string) file_get_contents( $file, false, null, 0, 8192 );
		if ( preg_match( '/^[ \t\/*#@]*Plugin Name:/mi', $head ) && preg_match( '/^[ \t\/*#@]*Version:\s*([^\r\n]+)/mi', $head, $m ) ) {
			$version = trim( $m[1] );
			break;
		}
	}
	if ( $version === null ) {
		$out( "  $slug: version not found (no main file with a Plugin Name header) -> check by hand" );
	} elseif ( version_compare( $version, $max, '<=' ) ) {
		$out( "  $slug $version: AFFECTED (<= $max). Update it." );
	} else {
		$out( "  $slug $version: fixed (> $max)" );
	}
}
if ( ! $seen ) {
	$out( '  none of the eight plugins is in the plugins folder now (they may have been installed before)' );
}
$out();

// 2. Files the payload plants.
$out( '== 2. Planted files' );
if ( is_dir( "$plugin_dir/" . ET_IOC_PLUGIN_DIR ) ) {
	$finding( 'fake plugin folder present: ' . "$plugin_dir/" . ET_IOC_PLUGIN_DIR . ' (delete the whole folder)' );
}
$mu_files = is_dir( $mu_dir ) ? array_values( array_filter( scandir( $mu_dir ), function ( $f ) { return $f[0] !== '.'; } ) ) : array();
foreach ( $mu_files as $f ) {
	if ( strpos( $f, ET_IOC_MU_PREFIX ) === 0 && substr( $f, -4 ) === '.php' ) {
		$finding( "must-use backdoor present: $mu_dir/$f" );
	}
}
$out( '  every must-use file (review any you did not install; timestamps can be faked):' );
if ( ! $mu_files ) {
	$out( '    (none)' );
}
foreach ( $mu_files as $f ) {
	$out( sprintf( '    %s  %s', gmdate( 'Y-m-d H:i', (int) filemtime( "$mu_dir/$f" ) ), $f ) );
}
$out();

// 3. Administrators, read straight from the users tables (the backdoor hides one from the Users screen).
$out( '== 3. Administrators (direct database read)' );
$caps   = $wpdb->esc_like( $wpdb->base_prefix ) . '%capabilities';
$admins = $wpdb->get_results( $wpdb->prepare(
	"SELECT DISTINCT u.ID, u.user_login, u.user_email, u.user_registered
	 FROM {$wpdb->users} u JOIN {$wpdb->usermeta} m ON m.user_id = u.ID
	 WHERE m.meta_key LIKE %s AND m.meta_value LIKE %s ORDER BY u.ID",
	$caps, '%' . $wpdb->esc_like( '"administrator"' ) . '%'
), ARRAY_A );
foreach ( $admins as $a ) {
	$email = strtolower( $a['user_email'] );
	$at    = strrpos( $email, '@' );
	$local = $at === false ? $email : substr( $email, 0, $at );
	$dom   = $at === false ? '' : substr( $email, $at + 1 );
	$login = strtolower( $a['user_login'] );
	$tag   = '';
	if ( $email === ET_IOC_EXACT_EMAIL ) {
		$tag = 'SUSPECT (hidden admin e-mail from the WordPress.org notice)';
	} elseif ( in_array( $dom, ET_IOC_EMAIL_HOSTS, true ) && strlen( $login ) >= 6 && strlen( $login ) <= 9
		&& preg_match( '/^' . preg_quote( $login, '/' ) . '[0-9]{2}$/', $local ) ) {
		$tag = 'SUSPECT (matches the payload account pattern)';
	} elseif ( in_array( $dom, ET_HIDDEN_HOSTS, true ) ) {
		$tag = 'REVIEW (hidden-admin domain, secondary sources)';
	}
	$out( sprintf( '  %-5s %-20s %-36s %s  %s', $a['ID'], $a['user_login'], $a['user_email'], $a['user_registered'], $tag ) );
	if ( strpos( $tag, 'SUSPECT' ) === 0 ) {
		$finding( "suspect administrator ID {$a['ID']} {$a['user_login']} <{$a['user_email']}>" );
	}
}
$out( '  ' . count( $admins ) . ' administrator(s). Compare with the count on Users > Administrator: a smaller number there means an account is hidden.' );
if ( is_multisite() ) {
	$supers = get_site_option( 'site_admins', array() );
	$out( '  super admins (network): ' . implode( ', ', (array) $supers ) );
}
$out();

// 4. Cached poisoned notice and the hidden-admin option, in every site's options table.
$out( '== 4. Cached notices and stored options' );
$tables = array( $wpdb->options );
if ( is_multisite() ) {
	$tables = array();
	foreach ( $wpdb->get_col( "SELECT blog_id FROM {$wpdb->blogs} ORDER BY blog_id" ) as $id ) {
		$tables[] = $wpdb->get_blog_prefix( (int) $id ) . 'options';
	}
}
foreach ( $tables as $t ) {
	$rows = $wpdb->get_results( $wpdb->prepare(
		"SELECT option_name, option_value FROM $t WHERE option_name LIKE %s",
		'\_transient\_%' . $wpdb->esc_like( '_notifications' )
	), ARRAY_A );
	foreach ( $rows as $r ) {
		if ( strpos( $r['option_name'], '_transient_timeout_' ) === 0 ) {
			continue;
		}
		$name = substr( $r['option_name'], strlen( '_transient_' ) );
		if ( stripos( $r['option_value'], ET_IOC_DOMAIN ) !== false ) {
			$finding( "poisoned notice cached in $t: transient '$name'. Delete it before any admin opens the dashboard." );
		} else {
			$out( "  $t: transient '$name' is clean" );
		}
	}
	foreach ( $wpdb->get_col( "SELECT option_name FROM $t WHERE option_name LIKE '\\_wp\\_%\\_hd'" ) as $o ) {
		if ( preg_match( '/^_wp_[0-9a-f]{6}_hd$/i', $o ) ) {
			$finding( "hidden-admin credential option in $t: $o (secondary sources)" );
		}
	}
}
if ( file_exists( "$content_dir/object-cache.php" ) ) {
	$out( '  note: a persistent object cache (object-cache.php) is installed. Transients may live there instead of' );
	$out( '        the database, so a clean result here does not cover them. Flush the object cache after updating.' );
}
$out();

// Verdict.
$out( '== Verdict' );
if ( $findings ) {
	$out( '  COMPROMISED: ' . count( $findings ) . ' indicator(s) found. Follow the cleanup in Phase 5, step 3.' );
	exit( 1 );
}
$out( '  No known indicators found. Still review the administrator and must-use lists above by eye,' );
$out( '  and check the access logs (Phase 2): the indicators are not exhaustive.' );
exit( 0 );
